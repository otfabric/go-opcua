// SPDX-License-Identifier: MIT

package ua

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
)

// doubling adds n Structures from 600 on, each with width fields of the next
// one, and an empty last one.
func doubling(t *testing.T, s *DynamicTypes, n, width, rank int32) {
	t.Helper()
	for i := range n {
		fields := make([]*StructureField, width)
		for j := range fields {
			fields[j] = dynField(fmt.Sprint(j), dynID(uint32(600+i+1)), rank)
		}
		require.NoError(t, s.Add(dynStructure(uint32(600+i), StructureTypeStructure, fields...)))
	}
	require.NoError(t, s.Add(dynStructure(uint32(600+n), StructureTypeStructure)))
}

// within fails the test when f takes long.
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("not bounded")
	}
}

// TestDynamicTypes_FieldLimit: the Structures of a body are bounded, also those
// that take no bytes.
func TestDynamicTypes_FieldLimit(t *testing.T) {
	eo := func(body ...byte) *ExtensionObject {
		return &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: dynStructure(600, StructureTypeStructure).structure().DefaultEncodingID}, RawBody: body}
	}
	s := NewDynamicTypes()
	doubling(t, s, 60, 2, valueRankScalar)
	within(t, func() { require.ErrorIs(t, s.DecodeExtensionObject(eo([]byte{}...)), StatusBadEncodingLimitsExceeded) })

	s = NewDynamicTypes()
	doubling(t, s, 10, 2, valueRankScalar)
	require.NoError(t, s.DecodeExtensionObject(eo([]byte{}...)))

	// Arrays of values that take no bytes.
	s = NewDynamicTypes()
	fields := make([]*StructureField, 100)
	body := []byte{}
	for i := range fields {
		fields[i] = dynField(fmt.Sprint(i), dynID(601), 1)
		body = append(body, 0xff, 0xff, 0, 0)
	}
	require.NoError(t, s.Add(dynStructure(600, StructureTypeStructure, fields...)))
	require.NoError(t, s.Add(dynStructure(601, StructureTypeStructure)))
	require.ErrorIs(t, s.DecodeExtensionObject(eo(body...)), StatusBadEncodingLimitsExceeded)

	// What a body has bytes for is within the limit.
	require.NoError(t, s.Add(dynStructure(600, StructureTypeStructure, dynField("A", dynID(602), 1))))
	require.NoError(t, s.Add(dynStructure(602, StructureTypeStructure, dynField("B", ns0(id.Byte), valueRankScalar))))
	n := maxDynamicFields + 1000
	body = append([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}, make([]byte, n)...)
	left := n
	require.NoError(t, s.decodeWithin(eo(body...), &left))
	require.Less(t, left, 10)
	require.ErrorIs(t, s.decodeWithin(eo(0xff, 0xff, 0, 0), new(int)), StatusBadDecodingError)
}

// TestDynamicTypes_MemoryLimit: the memory of the values of a body counts too.
func TestDynamicTypes_MemoryLimit(t *testing.T) {
	const n = 1 << 20
	for _, dt := range []uint32{id.LocalizedText, id.DataValue} {
		s := NewDynamicTypes()
		require.NoError(t, s.Add(dynStructure(600, StructureTypeStructure, dynField("A", ns0(dt), 1))))
		eo := func(n int) *ExtensionObject {
			return &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: dynID(601)},
				RawBody: append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0}, make([]byte, n)...)}
		}
		if dt == id.LocalizedText && strconv.IntSize == 32 {
			// It is smaller there: the memory is within the budget.
			require.NoError(t, s.DecodeExtensionObject(eo(n)))
		} else {
			require.ErrorIs(t, s.DecodeExtensionObject(eo(n)), StatusBadEncodingLimitsExceeded)
		}
		require.NoError(t, s.DecodeExtensionObject(eo(100_000)))
	}
}

// TestDynamicTypes_NestedExtensionObjects: ExtensionObjects in the fields of
// Structures count as a level, and the deepest ones stay undecoded.
func TestDynamicTypes_NestedExtensionObjects(t *testing.T) {
	s := NewDynamicTypes()
	dt := dynStructure(600, StructureTypeStructure, dynField("E", ns0(id.Structure), valueRankScalar))
	require.NoError(t, s.Add(dt))
	enc := dt.structure().DefaultEncodingID
	inner := &ExtensionObject{EncodingMask: ExtensionObjectEmpty, TypeID: &ExpandedNodeID{NodeID: NewTwoByteNodeID(0)}}
	for range 2 * MaxBinaryNestingDepth {
		b, err := inner.Encode()
		require.NoError(t, err)
		inner = &ExtensionObject{EncodingMask: ExtensionObjectBinary, TypeID: &ExpandedNodeID{NodeID: enc}, RawBody: b}
	}
	require.NoError(t, s.DecodeExtensionObject(inner))
	depth := 0
	for eo := inner; ; depth++ {
		d, ok := eo.Value.(*DynamicStructure)
		if !ok {
			break
		}
		eo = d.Fields[0].(*ExtensionObject)
	}
	require.InDelta(t, MaxBinaryNestingDepth, depth, 1)
}

// TestDynamicTypes_MinSize: the size of a Structure is found by looking at each
// definition once, and again when the set changes.
func TestDynamicTypes_MinSize(t *testing.T) {
	s := NewDynamicTypes()
	doubling(t, s, 200, 3, valueRankScalar)
	first := fieldCodec{kind: codecDynamic, dyn: s.Type(dynID(600))}
	within(t, func() { require.Equal(t, 0, s.minSize(first)) })
	require.NoError(t, s.Add(dynStructure(800, StructureTypeStructure, dynField("B", ns0(id.Byte), valueRankScalar))))
	within(t, func() { require.Equal(t, 1<<31-1, s.minSize(first)) })
	require.Equal(t, 1<<31-1, s.minSize(first))
}
