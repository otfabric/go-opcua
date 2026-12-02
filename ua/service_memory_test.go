// SPDX-License-Identifier: MIT

package ua

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// encodeService encodes v as a service message: its TypeID, then v.
func encodeService(t *testing.T, v any) []byte {
	t.Helper()
	typeID := NewFourByteExpandedNodeID(0, ServiceTypeID(v))
	head, err := typeID.Encode()
	require.NoError(t, err)
	body, err := Encode(v)
	require.NoError(t, err)
	return append(head, body...)
}

// TestDecodeServiceMemory: a message of byte strings holds about its length,
// one of many small structures many times its length, within what the
// decoder allows; errors are those of DecodeService.
func TestDecodeServiceMemory(t *testing.T) {
	large := encodeService(t, &WriteRequest{RequestHeader: &RequestHeader{}, NodesToWrite: []*WriteValue{{
		NodeID: NewTwoByteNodeID(1), Value: &DataValue{EncodingMask: DataValueValue, Value: MustVariant(bytes.Repeat([]byte{1}, 1<<20))},
	}}})
	_, v, memory, err := DecodeServiceMemory(large)
	require.NoError(t, err)
	require.IsType(t, &WriteRequest{}, v)
	require.GreaterOrEqual(t, memory, len(large))
	require.Less(t, memory, 2*len(large))

	values := make([]*WriteValue, 10000)
	for i := range values {
		values[i] = &WriteValue{NodeID: NewTwoByteNodeID(uint8(i)), Value: &DataValue{}}
	}
	many := encodeService(t, &WriteRequest{RequestHeader: &RequestHeader{}, NodesToWrite: values})
	_, _, memory, err = DecodeServiceMemory(many)
	require.NoError(t, err)
	require.Greater(t, memory, 10*len(many))
	require.LessOrEqual(t, memory, 16*len(many)+maxDynamicFields*budgetUnit+len(many))

	_, _, memory, err = DecodeServiceMemory(nil)
	require.Error(t, err)
	require.Zero(t, memory)
	_, _, memory, err = DecodeServiceMemory([]byte{1, 0, 0xff, 0xff})
	require.ErrorIs(t, err, StatusBadServiceUnsupported)
	require.Zero(t, memory)
}
