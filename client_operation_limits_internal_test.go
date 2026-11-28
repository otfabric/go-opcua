// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

func TestChunks(t *testing.T) {
	require.Equal(t, [][2]int{{0, 5}}, chunks(5, 0), "no limit")
	require.Equal(t, [][2]int{{0, 5}}, chunks(5, 5), "within the limit")
	require.Equal(t, [][2]int{{0, 2}, {2, 4}, {4, 5}}, chunks(5, 2))
	require.Equal(t, [][2]int{{0, 3}, {3, 6}}, chunks(6, 3))
}

func TestChunkHeader(t *testing.T) {
	require.Nil(t, chunkHeader(nil))
	h := &ua.RequestHeader{RequestHandle: 7, ReturnDiagnostics: ua.ReturnDiagnosticsAll}
	cp := chunkHeader(h)
	require.Equal(t, h, cp)
	require.NotSame(t, h, cp)
}

// TestMergedResponse: the DiagnosticInfos of the responses a request was
// split into refer to the joined string table, and a response without
// DiagnosticInfos gets empty ones, before and after a response that has
// some.
func TestMergedResponse(t *testing.T) {
	diag := func(sym int32) *ua.DiagnosticInfo {
		return &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoSymbolicID | ua.DiagnosticInfoLocalizedText, SymbolicID: sym, LocalizedText: sym + 1}
	}
	var m mergedResponse
	m.add(&ua.ResponseHeader{RequestHandle: 1, StringTable: []string{"a0", "a1"}}, nil, 2)
	m.add(&ua.ResponseHeader{RequestHandle: 2, StringTable: []string{"BadNodeIdUnknown", "unknown"}}, []*ua.DiagnosticInfo{diag(0), nil}, 2)
	m.add(nil, nil, 1)
	m.add(&ua.ResponseHeader{StringTable: []string{"BadTypeMismatch", "mismatch"}}, []*ua.DiagnosticInfo{diag(0)}, 1)

	require.Equal(t, uint32(1), m.header.RequestHandle, "the header of the first response")
	require.Equal(t, []string{"a0", "a1", "BadNodeIdUnknown", "unknown", "BadTypeMismatch", "mismatch"}, m.header.StringTable)
	require.Len(t, m.diags, 6, "one per operation")
	for _, i := range []int{0, 1, 4} {
		require.Nil(t, m.header.Diagnostic(m.diags[i]), i)
	}
	require.Nil(t, m.diags[3], "a nil DiagnosticInfo stays nil")
	require.Equal(t, "BadNodeIdUnknown", m.header.Diagnostic(m.diags[2]).SymbolicID)
	require.Equal(t, "unknown", m.header.Diagnostic(m.diags[2]).LocalizedText)
	require.Equal(t, "BadTypeMismatch", m.header.Diagnostic(m.diags[5]).SymbolicID)
	require.Equal(t, "mismatch", m.header.Diagnostic(m.diags[5]).LocalizedText)

	var first mergedResponse
	first.add(nil, nil, 1)
	require.NotNil(t, first.header)
	require.Empty(t, first.diags)
}

func TestShiftDiagnosticInfo(t *testing.T) {
	require.Nil(t, shiftDiagnosticInfo(nil, 3, 0))
	d := &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoSymbolicID, SymbolicID: 1}
	require.Same(t, d, shiftDiagnosticInfo(d, 0, 0), "nothing to shift")

	all := ua.DiagnosticInfoSymbolicID | ua.DiagnosticInfoNamespaceURI | ua.DiagnosticInfoLocalizedText | ua.DiagnosticInfoLocale | ua.DiagnosticInfoInnerDiagnosticInfo
	inner := &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoLocale, Locale: 0}
	d = &ua.DiagnosticInfo{EncodingMask: byte(all), SymbolicID: 0, NamespaceURI: 1, LocalizedText: 2, Locale: -1, InnerDiagnosticInfo: inner}
	got := shiftDiagnosticInfo(d, 10, 0)
	require.Equal(t, int32(10), got.SymbolicID)
	require.Equal(t, int32(11), got.NamespaceURI)
	require.Equal(t, int32(12), got.LocalizedText)
	require.Equal(t, int32(-1), got.Locale, "-1 is no string")
	require.Equal(t, int32(10), got.InnerDiagnosticInfo.Locale)
	require.Equal(t, int32(0), inner.Locale, "the original is not changed")
	require.Equal(t, int32(0), d.SymbolicID)

	// A member without its flag is not an index.
	unset := &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoAdditionalInfo, SymbolicID: 4}
	require.Equal(t, int32(4), shiftDiagnosticInfo(unset, 10, 0).SymbolicID)

	// The chain is followed to maxShiftDepth.
	chain := &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoSymbolicID}
	for range maxShiftDepth + 2 {
		chain = &ua.DiagnosticInfo{EncodingMask: ua.DiagnosticInfoSymbolicID | ua.DiagnosticInfoInnerDiagnosticInfo, InnerDiagnosticInfo: chain}
	}
	got = shiftDiagnosticInfo(chain, 1, 0)
	depth := 0
	for ; got.Has(ua.DiagnosticInfoInnerDiagnosticInfo) && got.SymbolicID == 1; got = got.InnerDiagnosticInfo {
		depth++
	}
	require.Equal(t, maxShiftDepth+1, depth)
}

func TestOperationLimitsWithoutSession(t *testing.T) {
	c, err := NewClient("opc.tcp://example.com:4840", InsecureNoSecurity())
	require.NoError(t, err)
	require.Zero(t, c.operationLimits(context.Background(), 10))
}
