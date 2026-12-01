// SPDX-License-Identifier: MIT

package uadp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/mdcache"
	"github.com/otfabric/go-opcua/ua"
)

// manyTypes is a DataSetMetaData with one Structure of n fields of different
// simple DataTypes, described after n others.
func manyTypes(n uint32) *ua.DataSetMetaDataType {
	dt := ua.NewNumericNodeID(1, 1)
	def := &ua.StructureDefinition{DefaultEncodingID: ua.NewNumericNodeID(3, 9_999_999)}
	md := &ua.DataSetMetaDataType{
		StructureDataTypes: []*ua.StructureDescription{{DataTypeID: dt, StructureDefinition: def}},
		Fields:             []*ua.FieldMetaData{{Name: "s", BuiltInType: uint8(ua.TypeIDExtensionObject), DataType: dt, ValueRank: -1}},
	}
	for i := range n {
		md.EnumDataTypes = append(md.EnumDataTypes, &ua.EnumDescription{DataTypeID: ua.NewNumericNodeID(2, i+1), BuiltInType: uint8(ua.TypeIDInt32)})
		md.SimpleDataTypes = append(md.SimpleDataTypes, &ua.SimpleTypeDescription{DataTypeID: ua.NewNumericNodeID(3, i+1), BuiltInType: uint8(ua.TypeIDByte)})
		def.Fields = append(def.Fields, &ua.StructureField{Name: "f", DataType: ua.NewNumericNodeID(3, n-i), ValueRank: -1})
	}
	return md
}

// TestRawDataTypesAreLookedUp: the descriptions of the DataTypes of a
// DataSetMetaData are looked up, not searched for.
func TestRawDataTypesAreLookedUp(t *testing.T) {
	t.Parallel()
	md := manyTypes(60_000)
	start := time.Now()
	nm, err := Decode(append(h(t, "01 03"), make([]byte, 30_000)...), &DecodeOptions{MetaData: metaLookup(md)})
	require.ErrorIs(t, err, ErrMalformed, "%v", nm)
	require.Less(t, time.Since(start), 5*time.Second)
}

// TestRawDataTypesAreKept: the DataTypes of a DataSetMetaData are resolved once
// for the receiver, until a type is registered or the DataSetMetaData is
// forgotten.
func TestRawDataTypesAreKept(t *testing.T) {
	t.Parallel()
	kept := NewRawDataTypes()
	md := manyTypes(3)
	bad := &ua.DataSetMetaDataType{Fields: []*ua.FieldMetaData{{Name: "x", BuiltInType: 99}}}
	opts := &DecodeOptions{MetaData: metaLookup(md), RawDataTypes: kept}
	msg := h(t, "01 03 01 02 03")
	for range 2 {
		nm, err := Decode(msg, opts)
		require.NoError(t, err)
		require.Len(t, nm.Messages[0].Fields, 1)
	}
	rt := kept.of(md, nil)
	require.Len(t, rt.resolved, 1)
	f, err := rt.field(0)
	require.NoError(t, err)
	again, err := kept.of(md, nil).field(0)
	require.NoError(t, err)
	require.Same(t, f, again)
	_, err = kept.of(bad, nil).field(0)
	require.ErrorIs(t, err, ErrUnsupported)
	_, err2 := kept.of(bad, nil).field(0)
	require.Same(t, err, err2)

	require.NotSame(t, rt, kept.of(md, []string{"urn:x"}), "other namespaces")
	rt = kept.of(md, nil)
	kept.Forget(md)
	kept.Forget(md)
	require.NotSame(t, rt, kept.of(md, nil))
	// More than fit make room for each other, many readers fit.
	large := make([]*ua.FieldMetaData, mdcache.DefaultLimit/8)
	for range 10 {
		kept.of(&ua.DataSetMetaDataType{Fields: large}, nil)
		require.LessOrEqual(t, kept.types.Size(), mdcache.DefaultLimit)
	}
	kept = NewRawDataTypes()
	first := kept.of(md, nil)
	for range 10_000 {
		kept.of(&ua.DataSetMetaDataType{Fields: large[:20]}, nil)
	}
	require.Same(t, first, kept.of(md, nil))
	require.Nil(t, kept.of(nil, nil).md)
}

// TestRawDataTypesAfterRegistration: a type that is registered is found. It does
// not run in parallel: the types are those of the program.
func TestRawDataTypesAfterRegistration(t *testing.T) {
	kept := NewRawDataTypes()
	md := manyTypes(1)
	rt := kept.of(md, nil)
	type registered struct{ A int32 }
	ua.RegisterExtensionObject(ua.NewNumericNodeID(3, 9_999_998), new(registered))
	require.NotSame(t, rt, kept.of(md, nil))
}

// TestOptionSetLength: the length of the ByteStrings is that of the highest bit
// number; a description without one has none.
func TestOptionSetLength(t *testing.T) {
	def := func(v ...int64) *ua.EnumDescription {
		d := &ua.EnumDefinition{}
		for _, n := range v {
			d.Fields = append(d.Fields, &ua.EnumField{Value: n})
		}
		return &ua.EnumDescription{EnumDefinition: d}
	}
	for _, d := range []*ua.EnumDescription{{}, def(), def(-1), def(8 * maxRawSize)} {
		_, ok := optionSetLength(d)
		require.False(t, ok)
	}
	n, ok := optionSetLength(def(7, 8, 0))
	require.True(t, ok)
	require.Equal(t, uint32(2), n)
}
