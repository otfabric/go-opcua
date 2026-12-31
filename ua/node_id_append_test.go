// SPDX-License-Identifier: MIT

package ua

import (
	"encoding"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
)

var _ encoding.TextAppender = (*NodeID)(nil)

// TestNodeID_AppendText: the text is that of String, whatever the NodeId is.
func TestNodeID_AppendText(t *testing.T) {
	for want, n := range map[string]*NodeID{
		"":                  nil,
		"i=0":               NewTwoByteNodeID(0),
		"i=85":              NewNumericNodeID(0, 85),
		"ns=1;i=300":        NewFourByteNodeID(1, 300),
		"ns=2;i=4294967295": NewNumericNodeID(2, 4294967295),
		"s=":                NewStringNodeID(0, ""),
		"ns=65535;s=a;b=ü":  NewStringNodeID(65535, "a;b=ü"),
		"ns=3;b=AQID":       NewByteStringNodeID(3, []byte{1, 2, 3}),
		"b=":                NewByteStringNodeID(0, nil),
		"g=":                {mask: NodeIDTypeGUID},
		"ns=4;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63": NewGUIDNodeID(4, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"),
		"ns=1;s=" + strings.Repeat("x", 300):          NewStringNodeID(1, strings.Repeat("x", 300)),
	} {
		b, err := n.AppendText([]byte("key:"))
		require.NoError(t, err)
		require.Equal(t, "key:"+want, string(b))
		require.Equal(t, want, n.String())
	}

	invalid := &NodeID{mask: 0x3f}
	b, err := invalid.AppendText([]byte("key:"))
	require.ErrorIs(t, err, errors.ErrInvalidNodeID)
	require.Equal(t, "key:", string(b))
	require.PanicsWithValue(t, "invalid node id type: 15", func() { _ = invalid.String() })
}

// TestNodeID_AppendTextAllocs: the lookup of a node by its NodeId allocates
// nothing.
func TestNodeID_AppendTextAllocs(t *testing.T) {
	nodes := map[string]int{"ns=2;s=Machine/Temperature": 1, "ns=2;i=5": 2, "ns=2;b=AQID": 3}
	for _, n := range []*NodeID{
		NewStringNodeID(2, "Machine/Temperature"), NewNumericNodeID(2, 5), NewByteStringNodeID(2, []byte{1, 2, 3}),
	} {
		require.Zero(t, testing.AllocsPerRun(100, func() {
			var buf [64]byte
			b, _ := n.AppendText(buf[:0])
			if nodes[string(b)] == 0 {
				t.Fatal("not found")
			}
		}))
	}
}
