// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"slices"
	"sync"

	"github.com/otfabric/go-opcua/internal/mdcache"
	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/ua"
)

// MetaDataIndexes keeps the indexes of the fields, namespaces and DataTypes of the
// DataSetMetaData that messages are decoded with, for DecodeOptions.Indexes. It
// knows the DataSetMetaData by its address, and keeps it until
// [MetaDataIndexes.Forget] or until it makes room for others: those that are kept
// have a bounded number of fields, namespaces and DataTypes together. It is safe
// for concurrent use.
type MetaDataIndexes struct {
	indexes *mdcache.Cache[*metaDataIndex]
}

// NewMetaDataIndexes returns an empty MetaDataIndexes.
func NewMetaDataIndexes() *MetaDataIndexes { return newMetaDataIndexes(mdcache.DefaultLimit) }

func newMetaDataIndexes(limit int) *MetaDataIndexes {
	return &MetaDataIndexes{indexes: mdcache.New[*metaDataIndex](limit)}
}

// Forget drops what is kept of a DataSetMetaData.
func (x *MetaDataIndexes) Forget(md *ua.DataSetMetaDataType) { x.indexes.Forget(md) }

// of returns the index of md for an application with the namespaces of array.
func (x *MetaDataIndexes) of(md *ua.DataSetMetaDataType, array []string) *metaDataIndex {
	if md == nil {
		return newMetaDataIndex(nil, array)
	}
	return x.indexes.Get(md,
		func(i *metaDataIndex) bool { return slices.Equal(i.array, array) },
		func() *metaDataIndex { return newMetaDataIndex(md, slices.Clone(array)) })
}

// metaDataIndex is what the values of the DataSetMessages of a DataSetMetaData are
// decoded and encoded with. Its functions do their work once, when they are used.
type metaDataIndex struct {
	array []string
	// names are the positions of the field names, the last field of a name
	// where several have it.
	names func() map[string]int
	// types are the StructureDescriptions, if any; byType and byEncoding the
	// DataTypes and their encodings by the text of the NodeId of the other.
	types              []*ua.StructureDescription
	byType, byEncoding func() map[string]*ua.NodeID
	// own are the namespaces of the DataSetMetaData, ns maps its
	// NamespaceIndexes to those of the values, nil if they are the same.
	own []ua.CodecOption
	ns  *nsindex.Map
}

func newMetaDataIndex(md *ua.DataSetMetaDataType, array []string) *metaDataIndex {
	x := &metaDataIndex{array: array, own: ownNamespaces(md)}
	if md == nil {
		return x
	}
	if len(array) > 0 && len(md.Namespaces) > 0 {
		x.ns = nsindex.New(nsindex.Table(md.Namespaces), array)
	}
	x.types = md.StructureDataTypes
	x.byType = sync.OnceValue(func() map[string]*ua.NodeID { return x.index(dataTypeIDOf, encodingIDOf) })
	x.byEncoding = sync.OnceValue(func() map[string]*ua.NodeID { return x.index(encodingIDOf, dataTypeIDOf) })
	x.names = sync.OnceValue(func() map[string]int {
		names := make(map[string]int, len(md.Fields))
		for i, f := range md.Fields {
			if f != nil {
				names[f.Name] = i
			}
		}
		return names
	})
	return x
}

// index returns, for the text of the NodeId from of each type, its NodeId to: that
// of the first one that has it.
func (x *metaDataIndex) index(from, to func(*ua.StructureDescription) *ua.NodeID) map[string]*ua.NodeID {
	m := make(map[string]*ua.NodeID, len(x.types))
	local := func(n *ua.NodeID) *ua.NodeID {
		if x.ns == nil {
			return n
		}
		return x.ns.NodeID(n)
	}
	for _, d := range x.types {
		if d == nil || d.StructureDefinition == nil || from(d) == nil {
			continue
		}
		key, n := local(from(d)).String(), to(d)
		if m[key] == nil && n != nil && !n.Equal(ua.NewTwoByteNodeID(0)) {
			m[key] = local(n)
		}
	}
	return m
}

// options are the namespaces and encodings of the values of a DataSetMessage:
// those of the application, or of its DataSetMetaData without a NamespaceArray. "The
// Subscriber must map namespace indices in received messages if the data is
// processed in the context of an OPC UA Server information model" (Part 14
// §6.2.3.2.2).
func (x *metaDataIndex) options(enc ua.DataTypeEncodings) []ua.CodecOption {
	co := slices.Clone(x.own)
	if len(x.array) > 0 {
		co = []ua.CodecOption{ua.WithNamespaceArray(x.array)}
	} else {
		enc = nil
	}
	if len(x.types) > 0 {
		enc = &encodings{x: x, next: enc}
	}
	return append(co, ua.WithDataTypeEncodings(enc))
}

func dataTypeIDOf(d *ua.StructureDescription) *ua.NodeID { return d.DataTypeID }
func encodingIDOf(d *ua.StructureDescription) *ua.NodeID {
	return d.StructureDefinition.DefaultEncodingID
}

// encodings are the Default Binary encodings in the StructureDescriptions of a
// DataSetMetaData ("shall be the Default Binary encoding", OPC 10000-3 §8.48), for
// the UaTypeIds of the Structures without a Go type (OPC 10000-6 §5.4.2.16).
type encodings struct {
	x *metaDataIndex
	// next are those of the types that are not in x, nil without any.
	next ua.DataTypeEncodings
}

// DataTypeOf is [ua.DataTypeEncodings].
func (e *encodings) DataTypeOf(encodingID *ua.NodeID) *ua.NodeID {
	n := e.x.byEncoding()[encodingID.String()]
	if n == nil && e.next != nil {
		n = e.next.DataTypeOf(encodingID)
	}
	return n
}

// EncodingOf is [ua.DataTypeEncodings].
func (e *encodings) EncodingOf(dataTypeID *ua.NodeID, encodingMask byte) *ua.NodeID {
	var n *ua.NodeID
	if encodingMask == ua.ExtensionObjectBinary {
		n = e.x.byType()[dataTypeID.String()]
	}
	if n == nil && e.next != nil {
		n = e.next.EncodingOf(dataTypeID, encodingMask)
	}
	return n
}
