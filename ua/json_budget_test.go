// SPDX-License-Identifier: MIT

package ua

import (
	"reflect"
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
	var s struct{ A []int32 }
	require.NoError(t, DecodeJSON([]byte(`{"A":[`+strings.Repeat("0,", 1<<20)+`0]}`), &s))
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
