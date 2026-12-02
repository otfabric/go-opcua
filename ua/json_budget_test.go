// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The Compact form has structures of three bytes; those of a document are
// bounded by its size.
func TestDecodeJSONStructureBudget(t *testing.T) {
	doc := func(element string, n int) []byte {
		return []byte(`{"ItemsToCreate":[` + strings.TrimSuffix(strings.Repeat(element+",", n), ",") + `]}`)
	}
	for _, element := range []string{"{}", "null"} {
		var v CreateMonitoredItemsRequest
		require.NoError(t, DecodeJSON(doc(element, 1000), &v))
		require.Len(t, v.ItemsToCreate, 1000)
		require.ErrorIs(t, DecodeJSON(doc(element, 200000), &v), StatusBadEncodingLimitsExceeded)
	}
	// Elements that are written out are within the size of the document.
	var v CreateMonitoredItemsRequest
	require.NoError(t, DecodeJSON(doc(`{"ItemToMonitor":{"NodeId":"i=2258","AttributeId":13}}`, 50000), &v))
	require.Len(t, v.ItemsToCreate, 50000)
	// So are the numbers of an array that fits the budget of its tree.
	var s struct{ A []int32 }
	require.NoError(t, DecodeJSON([]byte(`{"A":[`+strings.Repeat("0,", 200000)+`0]}`), &s))
	require.Len(t, s.A, 200001)
}

// The tree of a document is bounded by its size: a document whose tree would
// take more is refused before the tree is built, and the tree of one that fits
// has no spare capacity.
func TestParseJSONTreeBudget(t *testing.T) {
	allocated := func(f func()) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	numbers := func(n int) []byte { return []byte(`{"A":[` + strings.Repeat("0,", n) + `0]}`) }
	var tooLarge [][]byte
	if jsonNodeSize+1 > 2*jsonTreeFactor { // not where a jsonNode has 40 bytes (32-bit)
		tooLarge = [][]byte{
			numbers(1 << 20), // 2 MiB: a tree of 77 MB
			[]byte(`[` + strings.Repeat(`[0],`, 1<<20) + `0]`),
		}
	}
	for _, doc := range tooLarge {
		var err error
		bytes := allocated(func() { _, err = parseJSON(doc, DefaultCodecMaxDepth) })
		require.ErrorIs(t, err, StatusBadEncodingLimitsExceeded)
		t.Logf("a document of %d bytes is refused after %d bytes allocated", len(doc), bytes)
		// The first pass allocates the counts of the arrays and objects alone:
		// four bytes each, at most one for every four bytes of the document,
		// in a slice that doubles as it grows.
		require.Less(t, bytes, 4*uint64(len(doc)), "refused before the tree is built")
		var s struct{ A []int32 }
		require.ErrorIs(t, DecodeJSON(doc, &s), StatusBadEncodingLimitsExceeded)
	}
	// Documents of other values are within it at any size.
	for _, doc := range [][]byte{
		[]byte(`[` + strings.Repeat(`{"X":1,"Y":2},`, 150000) + `0]`),
		[]byte(`[` + strings.Repeat(`"",`, 1<<20) + `0]`),
		[]byte(`[` + strings.Repeat(`100,`, 1<<20) + `0]`),
	} {
		_, err := parseJSON(doc, DefaultCodecMaxDepth)
		require.NoError(t, err)
	}

	// The tree of a document that fits takes what was counted for it.
	doc := numbers(200000)
	var root *jsonNode
	var err error
	bytes := allocated(func() { root, err = parseJSON(doc, DefaultCodecMaxDepth) })
	require.NoError(t, err)
	require.Len(t, root.get("A").arr, 200001)
	t.Logf("the tree of a document of %d bytes takes %d bytes", len(doc), bytes)
	require.LessOrEqual(t, bytes, uint64(minElementBudget))
	var exact func(n *jsonNode)
	exact = func(n *jsonNode) {
		require.Equal(t, len(n.arr), cap(n.arr))
		require.Equal(t, len(n.keys), cap(n.keys))
		for i := range n.arr {
			exact(&n.arr[i])
		}
	}
	exact(root)
	root, err = parseJSON([]byte(`{"a":[1,{"b":"x","c":[]},{}],"d":{"e":true,"f":null}}`), DefaultCodecMaxDepth)
	require.NoError(t, err)
	exact(root)
	require.Equal(t, []string{"a", "d"}, root.keys)
	require.Equal(t, "x", root.get("a").arr[1].get("b").s)
	require.NotNil(t, root.get("a").arr[1].get("c").arr, "an empty array")
	require.True(t, root.get("d").get("e").b)

	// The budget runs out where it does: at an array or object, at a member
	// of an array or object, at a string or number. What a document takes is
	// enough.
	scan := func(doc string, left int64) error {
		p := &jsonParser{data: []byte(doc), maxDepth: DefaultCodecMaxDepth, scan: true, left: left}
		return p.document(&p.scratch)
	}
	for _, tc := range []struct {
		doc  string
		left int64
	}{
		{`[0]`, jsonCountSize - 1},
		{`{"a":0}`, jsonCountSize - 1},
		{`[0]`, jsonCountSize + jsonNodeSize - 1},
		{`{"a":0}`, jsonCountSize + jsonNodeSize + jsonStringSize + 2},
		{`[0]`, jsonCountSize + jsonNodeSize},
		{`[""]`, jsonCountSize + jsonNodeSize + 1},
	} {
		require.ErrorIs(t, scan(tc.doc, tc.left), StatusBadEncodingLimitsExceeded, "%s with %d", tc.doc, tc.left)
	}
	for doc, size := range map[string]int64{
		`[0]`:     jsonCountSize + jsonNodeSize + 1,
		`{"a":0}`: jsonCountSize + jsonNodeSize + jsonStringSize + 3 + 1,
		`[""]`:    jsonCountSize + jsonNodeSize + 2,
		`[[]]`:    jsonCountSize + jsonNodeSize,
	} {
		require.NoError(t, scan(doc, size), doc)
		require.ErrorIs(t, scan(doc, size-1), StatusBadEncodingLimitsExceeded, doc)
	}

	// The first pass finds the errors of syntax, the second duplicate names.
	for _, bad := range []string{`["\x"]`, `{"\q":1}`, `["a`, `{"a":1,"a":2}`, `[0`, `[0 1]`} {
		_, err := parseJSON([]byte(bad), DefaultCodecMaxDepth)
		require.ErrorIs(t, err, StatusBadDecodingError, bad)
	}
	_, err = parseJSON([]byte(`["\u00e9\n"]`), DefaultCodecMaxDepth)
	require.NoError(t, err)
}

type budgetTree struct {
	Children []*budgetTree
	Next     *budgetTree
	Number   int16
}

type budgetOptional struct {
	Always uint32
	Maybe  *uint32 `opcua:"Maybe,optional"`
}

func TestValueSize(t *testing.T) {
	size := func(v any) int { return int(reflect.TypeOf(v).Size()) }
	ptr := size(&NodeID{})
	for _, tt := range []struct {
		v    any
		want int
	}{
		{"", size("")}, {[]byte{}, size([]byte{})}, {uint64(0), 8},
		{&NodeID{}, ptr + size(NodeID{})}, {&Variant{}, ptr + size(Variant{})},
		{ReadValueID{}, size(ReadValueID{}) + size(NodeID{}) + size(QualifiedName{})},
		{&ReadValueID{}, ptr + size(ReadValueID{}) + size(NodeID{}) + size(QualifiedName{})},
		{budgetTree{}, 2 * size(budgetTree{})},
		{budgetOptional{}, size(budgetOptional{})},
	} {
		for range 2 { // the second one may be cached
			require.Equal(t, tt.want, valueSize(reflect.TypeOf(tt.v)), "%T", tt.v)
		}
	}
}

// The elements of the arrays of Variants count too, and so do those of every
// request.
func TestDecodeJSONElementBudget(t *testing.T) {
	list := func(element string, n int) string {
		return "[" + strings.TrimSuffix(strings.Repeat(element+",", n), ",") + "]"
	}
	for _, doc := range []string{
		`{"NodesToWrite":` + list("{}", 700000) + `}`,
		`{"NodesToWrite":` + list(`{"Value":{"UaType":23,"Value":`+list("{}", 2000)+`}}`, 300) + `}`,
	} {
		var v WriteRequest
		require.ErrorIs(t, DecodeJSON([]byte(doc), &v), StatusBadEncodingLimitsExceeded)
	}
	// What a response may well have: many results that are all default.
	var v CallResponse
	require.NoError(t, DecodeJSON([]byte(`{"Results":`+list("{}", 100000)+`}`), &v))
	require.Len(t, v.Results, 100000)
}
