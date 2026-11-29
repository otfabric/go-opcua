// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestRegisterNodes_Unknown: "RegisterNodes does not validate the NodeIds
// from the request. Servers will simply copy unknown NodeIds in the response.
// Structural NodeId errors (size violations, invalid id types) will cause the
// complete Service to fail" (OPC 10000-4 §5.9.5.1), with Bad_NodeIdInvalid
// (Table 44). Part 3 §8.2.4 has the sizes.
func TestRegisterNodes_Unknown(t *testing.T) {
	srv := newTestServer()
	ns, _ := addTestNamespace(srv)
	known := ns.AddNewVariableStringNode("known", int32(1)).ID()
	svc := &ViewService{srv: srv}
	register := func(ids ...*ua.NodeID) ([]*ua.NodeID, error) {
		resp, err := svc.RegisterNodes(context.Background(), nil, &ua.RegisterNodesRequest{
			RequestHeader: reqHeader(), NodesToRegister: ids}, 1)
		if err != nil {
			require.Nil(t, resp)
			return nil, err
		}
		return resp.(*ua.RegisterNodesResponse).RegisteredNodeIDs, nil
	}

	opaque := func(n int) *ua.NodeID { return ua.NewByteStringNodeID(ns.ID(), make([]byte, n)) }
	ids := []*ua.NodeID{
		known,
		ua.NewStringNodeID(ns.ID(), "unknown"),
		ua.NewStringNodeID(999, "unknown namespace"),
		ua.NewTwoByteNodeID(0), // the null NodeId
		ua.NewGUIDNodeID(1, "01020304-0506-0708-090a-0b0c0d0e0f10"),
		ua.NewStringNodeID(1, strings.Repeat("é", 4096)), // characters, not bytes
		opaque(4094), opaque(4095), opaque(4096),
	}
	got, err := register(ids...)
	require.NoError(t, err)
	require.Equal(t, ids, got)

	for name, bad := range map[string]*ua.NodeID{
		"string": ua.NewStringNodeID(1, strings.Repeat("é", 4097)),
		"opaque": opaque(4097),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := register(known, bad)
			require.ErrorIs(t, err, ua.StatusBadNodeIDInvalid)
		})
	}
	// A nil NodeId is how the JSON encoding hands over a null one.
	require.False(t, nodeIDTooLong(nil))
}
