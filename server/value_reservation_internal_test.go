package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestValueReservationWaitEnds: a write of a Value that waits for another
// write ends its wait with its context, with Bad_Timeout and without a
// change: the Write service, WriteValue and UpdateValue.
func TestValueReservationWaitEnds(t *testing.T) {
	t.Parallel()
	s, ns, sess, hdr, _ := decisionServer(t, nil)
	n := ns.AddNewVariableStringNode("reserved", int32(1))
	ended, cancel := context.WithCancel(context.Background())
	cancel()

	before, relocked, st := lockValue(ended, ns, n.ID(), n, true)
	require.Equal(t, ua.StatusOK, st, "a free Value is reserved also with an ended context")
	require.False(t, relocked)
	require.Equal(t, int32(1), valueBefore(ns, n.ID(), before).Value.Value())

	// n stays reserved: every write below waits and gives up.
	_, relocked, st = lockValue(ended, ns, n.ID(), n, true)
	require.Equal(t, ua.StatusBadTimeout, st)
	require.True(t, relocked)

	write := &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: n.ID(), AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}}
	resp := s.serve(context.WithValue(ended, laterKey{}, &later{srv: s}), nil, 1, write)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTimeout}, resp.(*ua.WriteResponse).Results)

	caller := context.WithValue(ended, methodCallerKey{}, &MethodCaller{SessionID: sess.ID})
	require.Equal(t, ua.StatusBadTimeout, s.WriteValue(caller, n.ID(), ua.MustVariant(int32(8))))
	called := false
	require.Equal(t, ua.StatusBadTimeout, s.UpdateValue(caller, n.ID(), func(cur *ua.Variant) (*ua.Variant, ua.StatusCode) {
		called = true
		return cur, ua.StatusOK
	}))
	require.False(t, called)
	n.valueMu.end()
	require.Equal(t, int32(1), n.Value().Value.Value())
}
