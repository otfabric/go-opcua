// SPDX-License-Identifier: MIT

package jsonmsg

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/pubsub/message"
	"github.com/otfabric/go-opcua/ua"
)

func allocatedBytes(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// dataSetMessages is a ua-data NetworkMessage of n DataSetMessages of
// writer 1, each with the one field named field.
func dataSetMessages(n int, field string) []byte {
	var b strings.Builder
	b.WriteString(`{"MessageType":"ua-data","PublisherId":"7","Messages":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"DataSetWriterId":1,"Payload":{%q:%d}}`, field, i)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

// TestDecodeIndexesMetaDataOncePerMessage: the DataSetMessages of a
// NetworkMessage share the index of the field names of their
// DataSetMetaData, so decoding the most DataSetMessages a NetworkMessage
// may have against the largest DataSetMetaData stays within a budget.
func TestDecodeIndexesMetaDataOncePerMessage(t *testing.T) {
	md := &ua.DataSetMetaDataType{Fields: make([]*ua.FieldMetaData, DefaultMaxFields)}
	for i := range md.Fields {
		md.Fields[i] = &ua.FieldMetaData{Name: fmt.Sprintf("f%d", i), BuiltInType: byte(ua.TypeIDInt64), ValueRank: -1}
	}
	lookups := 0
	opts := &DecodeOptions{MetaData: func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType {
		lookups++
		return md
	}}
	last := fmt.Sprintf("f%d", DefaultMaxFields-1)
	for _, n := range []int{1, 64, DefaultMaxDataSetMessages} {
		in := dataSetMessages(n, last)
		lookups = 0
		var nm *message.NetworkMessage
		var err error
		alloc := allocatedBytes(func() { nm, err = Decode(in, opts) })
		require.NoError(t, err)
		require.Len(t, nm.Messages, n)
		require.Equal(t, n, lookups)
		require.Less(t, alloc, uint64(64<<20), "bytes allocated for %d DataSetMessages against %d fields", n, len(md.Fields))
		for i, dsm := range nm.Messages {
			require.Len(t, dsm.Fields, 1)
			require.EqualValues(t, DefaultMaxFields-1, dsm.Fields[0].Index)
			require.Equal(t, int64(i), dsm.Fields[0].Value.Value.Value())
		}
	}
}

// TestDecodeFieldNamesPerMetaData: within one NetworkMessage, each
// DataSetMessage is matched to the DataSetMetaData of its own writer; a
// name several fields share is the last of them.
func TestDecodeFieldNamesPerMetaData(t *testing.T) {
	t.Parallel()
	field := func(name string) *ua.FieldMetaData {
		return &ua.FieldMetaData{Name: name, BuiltInType: byte(ua.TypeIDInt64), ValueRank: -1}
	}
	mds := map[uint16]*ua.DataSetMetaDataType{
		1: {Fields: []*ua.FieldMetaData{field("a"), field("b"), field("c")}},
		2: {Fields: []*ua.FieldMetaData{field("c"), nil, field("a")}},
		3: {Fields: []*ua.FieldMetaData{field("a"), field("x"), field("a")}},
	}
	opts := &DecodeOptions{MetaData: func(_ message.PublisherID, _, w uint16) *ua.DataSetMetaDataType {
		return mds[w]
	}}
	in := `{"MessageType":"ua-data","PublisherId":"7","Messages":[
		{"DataSetWriterId":1,"Payload":{"c":1,"a":2}},
		{"DataSetWriterId":2,"Payload":{"a":3,"c":4}},
		{"DataSetWriterId":1,"Payload":{"b":5}},
		{"DataSetWriterId":3,"Payload":{"a":6,"x":7}},
		{"DataSetWriterId":2,"Payload":{"c":8}}]}`
	nm, err := Decode([]byte(in), opts)
	require.NoError(t, err)
	type got struct {
		index uint16
		value int64
	}
	var out [][]got
	for _, dsm := range nm.Messages {
		var fs []got
		for _, f := range dsm.Fields {
			fs = append(fs, got{f.Index, f.Value.Value.Value().(int64)})
		}
		out = append(out, fs)
	}
	require.Equal(t, [][]got{
		{{0, 2}, {2, 1}},
		{{0, 4}, {2, 3}},
		{{1, 5}},
		{{1, 7}, {2, 6}},
		{{0, 8}},
	}, out)

	_, err = Decode([]byte(`{"MessageType":"ua-data","PublisherId":"7","Messages":[{"DataSetWriterId":2,"Payload":{"b":1}}]}`), opts)
	require.ErrorIs(t, err, ErrDecode, "a field the metadata does not have")
}

// TestDecodeFieldNameIndexesAreBounded: the indexes of one message cover
// at most maxIndexedFields fields, also when every DataSetMessage is
// matched to a DataSetMetaData of its own, and the index of a
// DataSetMetaData is reused.
func TestDecodeFieldNameIndexesAreBounded(t *testing.T) {
	t.Parallel()
	fields := make([]*ua.FieldMetaData, DefaultMaxFields)
	for i := range fields {
		fields[i] = &ua.FieldMetaData{Name: fmt.Sprintf("f%d", i)}
	}
	d := &decoder{opts: &DecodeOptions{}}
	first := &ua.DataSetMetaDataType{Fields: fields}
	d.index(first)
	for k := range 3 * maxIndexedFields / DefaultMaxFields {
		md := &ua.DataSetMetaDataType{Fields: fields}
		require.Len(t, d.index(md).names(), DefaultMaxFields)
		require.LessOrEqual(t, d.indexes.indexes.Size(), maxIndexedFields, "after %d DataSetMetaData", k+2)
	}

	d = &decoder{opts: &DecodeOptions{}}
	index := d.index(first).names()
	require.Equal(t, reflect.ValueOf(index).UnsafePointer(), reflect.ValueOf(d.index(first).names()).UnsafePointer(), "the index is reused")
	require.Equal(t, DefaultMaxFields+1, d.indexes.indexes.Size())
	require.Nil(t, d.index(nil).names)
}

// TestDecodeKeepsIndexes: with Indexes, the index of a DataSetMetaData is built
// once for all messages and their DataSetMessages, until it is forgotten or the
// NamespaceArray is another one.
func TestDecodeKeepsIndexes(t *testing.T) {
	const types, messages = 4096, 1024
	dt := func(i int) *ua.NodeID { return ua.NewStringNodeID(1, fmt.Sprintf("%03000d", i)) }
	md := &ua.DataSetMetaDataType{
		Namespaces: make([]string, 1024),
		Fields: []*ua.FieldMetaData{{Name: "f", BuiltInType: byte(ua.TypeIDExtensionObject), DataType: dt(0), ValueRank: -1},
			{Name: "v", BuiltInType: byte(ua.TypeIDVariant), ValueRank: -1}},
	}
	for i := range md.Namespaces {
		md.Namespaces[i] = fmt.Sprint("urn:", i)
	}
	for i := range types {
		md.StructureDataTypes = append(md.StructureDataTypes, &ua.StructureDescription{DataTypeID: dt(i),
			StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, uint32(i+1))}})
	}
	in := []byte(`{"MessageType":"ua-data","PublisherId":"7","Messages":[` +
		strings.Repeat(`{"DataSetWriterId":1,"Payload":{"f":{"UaEncoding":1,"UaBody":"AQ=="}}},`, messages-1) +
		`{"DataSetWriterId":1,"Payload":{"f":{"UaEncoding":1,"UaBody":"AQ=="}}}]}`)
	opts := &DecodeOptions{
		MetaData: func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return md },
		Indexes:  NewMetaDataIndexes(),
	}
	const budget = 128 << 20 // an index takes a tenth of it
	var nm *message.NetworkMessage
	var err error
	alloc := allocatedBytes(func() { nm, err = Decode(in, opts) })
	require.NoError(t, err)
	require.Len(t, nm.Messages, messages)
	eo := nm.Messages[messages-1].Fields[0].Value.Value.Value().(*ua.ExtensionObject)
	require.Equal(t, "ns=1;i=1", eo.TypeID.NodeID.String())
	require.Less(t, alloc, uint64(budget))
	one := []byte(`{"MessageType":"ua-data","PublisherId":"7","Messages":[{"DataSetWriterId":1,"Payload":{"f":{"UaEncoding":1,"UaBody":"AQ=="}}}]}`)
	alloc = allocatedBytes(func() {
		for range 100 {
			_, err = Decode(one, opts)
			require.NoError(t, err)
		}
	})
	require.Less(t, alloc, uint64(8<<20))

	x := opts.Indexes.of(md, nil)
	require.Same(t, x, opts.Indexes.of(md, nil))
	require.NotSame(t, x, opts.Indexes.of(md, []string{"http://opcfoundation.org/UA/", "urn:a"}))
	x = opts.Indexes.of(md, nil)
	opts.Indexes.Forget(md)
	require.NotSame(t, x, opts.Indexes.of(md, nil))
}

// TestDecodeTypeIDsAreBounded: the UaTypeIds that are added to the Structures of a
// message take a bounded number of bytes.
func TestDecodeTypeIDsAreBounded(t *testing.T) {
	field := func(name string, rank int32, id int) *ua.FieldMetaData {
		return &ua.FieldMetaData{Name: name, BuiltInType: byte(ua.TypeIDExtensionObject), DataType: ua.NewStringNodeID(0, strings.Repeat("x", id)), ValueRank: rank}
	}
	const n = 40_000
	md := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{field("short", 1, 50), field("long", 1, 3800), field("scalar", -1, 3800)},
		StructureDataTypes: []*ua.StructureDescription{{DataTypeID: ua.NewStringNodeID(0, strings.Repeat("x", 3800)),
			StructureDefinition: &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(1, 1)}}}}
	opts := &DecodeOptions{MetaData: func(message.PublisherID, uint16, uint16) *ua.DataSetMetaDataType { return md }}
	decode := func(payload string) (err error) {
		in := []byte(`{"MessageType":"ua-data","PublisherId":"7","Messages":[` + payload + `]}`)
		alloc := allocatedBytes(func() { _, err = Decode(in, opts) })
		require.Less(t, alloc, uint64(400<<20))
		return err
	}
	array := `[` + strings.Repeat(`{"a":1},`, n-1) + `{"a":1}]`
	err := decode(`{"DataSetWriterId":1,"Payload":{"long":` + array + `}}`)
	require.ErrorIs(t, err, ErrDecode)
	require.ErrorContains(t, err, "UaTypeIds")
	scalars := strings.Repeat(`{"DataSetWriterId":1,"Payload":{"scalar":null}},`, 4000)
	require.NoError(t, decode(strings.TrimSuffix(scalars, ",")))
	scalars = strings.Repeat(`{"DataSetWriterId":1,"Payload":{"scalar":{"UaEncoding":1,"UaBody":"AQ=="}}},`, 4000)
	require.ErrorContains(t, decode(strings.TrimSuffix(scalars, ",")), "UaTypeIds")
	err = decode(`{"DataSetWriterId":1,"Payload":{"short":` + array + `}}`)
	require.True(t, err == nil || !strings.Contains(err.Error(), "UaTypeIds"), "%v", err)
}
