// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// TestDynamicTypes_RegistryLimits: the DataTypes and the unknown encodings that
// a client keeps are bounded.
func TestDynamicTypes_RegistryLimits(t *testing.T) {
	f := newFakeTypes()
	c := newFakeClient(t, f)
	ctx := context.Background()
	d := c.dynamic()
	c.DynamicTypes() // of the namespace table
	for i := range maxUnknownEncodings {
		d.markUnknown(fmt.Sprint(i))
	}
	require.Len(t, d.unknown, maxUnknownEncodings)
	require.Error(t, c.DecodeExtensionObjects(ctx, rawEO(fakeID(2, 100), []byte{1})))
	require.Len(t, d.unknown, 1)
	require.True(t, d.isUnknown(fakeID(2, 100).String()))

	f.set(func(f *fakeTypes) { f.structure(fakeID(2, 1), fakeID(2, 101)) })
	for i := range maxCachedTypes {
		u := uriNodeID{uri: "urn:another", id: fmt.Sprintf("i=%d", i)}
		d.cache[u] = &cachedType{dataType: u}
	}
	require.ErrorIs(t, c.LoadDataTypes(ctx, fakeID(2, 1)), ua.StatusBadTooManyOperations)
	require.Len(t, d.cache, maxCachedTypes)
	clear(d.cache)
	require.NoError(t, c.LoadDataTypes(ctx, fakeID(2, 1)))
}

// TestDynamicTypes_DecodeLimits: the ExtensionObjects of one value have the
// field limit of one in common, and those that are nested deep in Variants stay
// undecoded.
func TestDynamicTypes_DecodeLimits(t *testing.T) {
	c := &Client{cfg: &Config{}}
	c.atomicNamespaces.Store(fakeNamespaces)
	add := func(n uint32, fields ...*ua.StructureField) {
		require.NoError(t, c.DynamicTypes().Add(&ua.DynamicType{DataTypeID: fakeID(2, n), Definition: &ua.StructureDefinition{DefaultEncodingID: fakeID(2, 100+n), Fields: fields}}))
	}
	// 2^18 Structures without bytes.
	add(0)
	for i := uint32(1); i <= 18; i++ {
		add(i, field("A", fakeID(2, i-1)), field("B", fakeID(2, i-1)))
	}
	var eos []*ua.ExtensionObject
	for range 20 {
		eos = append(eos, &ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: fakeID(2, 118)}, RawBody: []byte{}})
	}
	require.ErrorIs(t, c.decodeDynamic(context.Background(), eos, false), ua.StatusBadEncodingLimitsExceeded)
	require.NotNil(t, eos[0].Value)
	require.Nil(t, eos[19].Value)

	add(50, field("V", ua.NewNumericNodeID(0, id.BaseDataType)))
	value := ua.MustVariant(int32(1))
	for range maxDecodePasses + 1 {
		b, err := value.Encode()
		require.NoError(t, err)
		value = ua.MustVariant(&ua.ExtensionObject{EncodingMask: ua.ExtensionObjectBinary, TypeID: &ua.ExpandedNodeID{NodeID: fakeID(2, 150)}, RawBody: b})
	}
	b, err := value.Encode()
	require.NoError(t, err)
	value = new(ua.Variant)
	_, err = value.Decode(b)
	require.NoError(t, err)
	require.ErrorIs(t, c.decodeDynamic(context.Background(), value, false), ua.StatusBadEncodingLimitsExceeded)
}
