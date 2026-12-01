// SPDX-License-Identifier: MIT

package mdcache

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func TestCache(t *testing.T) {
	t.Parallel()
	c := New[int](10)
	n := 0
	build := func() int { n++; return n }
	valid := func(int) bool { return true }
	a := &ua.DataSetMetaDataType{Fields: make([]*ua.FieldMetaData, 2), Namespaces: []string{"urn:x"},
		StructureDataTypes: make([]*ua.StructureDescription, 1), EnumDataTypes: make([]*ua.EnumDescription, 1),
		SimpleDataTypes: make([]*ua.SimpleTypeDescription, 1)}
	require.Equal(t, 1, c.Get(a, valid, build))
	require.Equal(t, 1, c.Get(a, valid, build))
	require.Equal(t, 7, c.Size())
	require.Equal(t, 2, c.Get(a, func(x int) bool { return x != 1 }, build), "not valid any more")
	require.Equal(t, 7, c.Size())

	b := &ua.DataSetMetaDataType{Fields: make([]*ua.FieldMetaData, 2)}
	require.Equal(t, 3, c.Get(b, valid, build))
	require.Equal(t, 2, c.Len())
	require.Equal(t, 10, c.Size())
	require.Equal(t, 2, c.Get(a, valid, build))
	c.Forget(b)
	c.Forget(b)
	require.Equal(t, 1, c.Len())
	require.Equal(t, 7, c.Size())

	// Those beyond the limit make room, one that is larger is kept alone.
	for range 30 {
		c.Get(&ua.DataSetMetaDataType{Fields: make([]*ua.FieldMetaData, 2)}, valid, build)
		require.LessOrEqual(t, c.Size(), 10)
	}
	large := &ua.DataSetMetaDataType{Fields: make([]*ua.FieldMetaData, 20)}
	c.Get(large, valid, build)
	require.Equal(t, 1, c.Len())
	require.Equal(t, 21, c.Size())
	c.Forget(large)
	require.Zero(t, c.Size())
}

// TestCacheInTurn: more DataSetMetaData than fit, in turn, are found most times.
func TestCacheInTurn(t *testing.T) {
	t.Parallel()
	const limit = 1000
	c := New[int](limit)
	mds := make([]*ua.DataSetMetaDataType, limit+limit/10)
	for i := range mds {
		mds[i] = &ua.DataSetMetaDataType{}
	}
	builds := 0
	for range 20 {
		for _, md := range mds {
			c.Get(md, func(int) bool { return true }, func() int { builds++; return 0 })
		}
	}
	require.Less(t, builds, 20*len(mds)/2)
}

func TestCacheConcurrent(t *testing.T) {
	t.Parallel()
	c := New[int](8)
	mds := make([]*ua.DataSetMetaDataType, 16)
	for i := range mds {
		mds[i] = &ua.DataSetMetaDataType{}
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range 1000 {
				c.Get(mds[i%len(mds)], func(int) bool { return true }, func() int { return i })
				c.Forget(mds[(i+3)%len(mds)])
			}
		})
	}
	wg.Wait()
	require.LessOrEqual(t, c.Len(), 8)
}
