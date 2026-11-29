// SPDX-License-Identifier: MIT

package fxcm

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// TestTargetURI: the ServerUri of a call (OPC 10000-5 §6.4.36).
func TestTargetURI(t *testing.T) {
	t.Parallel()
	addr := ServerAddress{Address: "opc.tcp://x", ServerURI: "urn:configured"}
	assert.Equal(t, "urn:s", (&target{addr: addr, sess: &clientSession{peer: &fakePeer{}, uri: "urn:s"}}).uri(), "an IdentifiedSession")
	assert.Equal(t, "urn:configured", (&target{addr: addr, sess: &clientSession{peer: &fakePeer{}}}).uri())
	plain := &target{addr: addr, sess: serverArray{uris: []string{"urn:read"}}}
	assert.Equal(t, "urn:configured", plain.uri(), "not identified: nothing is read")
	plain.identify(t.Context())
	assert.Equal(t, "urn:read", plain.uri())
}

// TestTargetExpanded: the ObjectId and MethodId of a call "shall use a
// namespaceUri, the serverIndex shall be set to 0" (OPC 10000-5 §6.4.37).
func TestTargetExpanded(t *testing.T) {
	t.Parallel()
	tg := &target{nsa: []string{"http://opcfoundation.org/UA/", "urn:a"}}
	assert.Equal(t, ua.NewTwoByteExpandedNodeID(0), tg.expanded(nil))
	e := tg.expanded(ua.NewNumericNodeID(1, 7))
	assert.Equal(t, "urn:a", e.NamespaceURI)
	assert.Equal(t, uint32(7), e.NodeID.IntID())
	assert.Zero(t, e.ServerIndex)
	assert.Empty(t, tg.expanded(ua.NewNumericNodeID(5, 7)).NamespaceURI, "an index the NamespaceArray does not have")
}

// TestCloseFailures: the errors a CloseConnections call returned (§8.11).
func TestCloseFailures(t *testing.T) {
	t.Parallel()
	recs := make([]*record, 4)
	for i := range recs {
		recs[i] = &record{EndpointRecord: EndpointRecord{Endpoint: EndpointRef{Connection: string(rune('A' + i)), Endpoint: 1}, NodeID: ua.NewNumericNodeID(1, uint32(i))}}
	}
	f := Failure{FxError: uafx.FxErrorCloseConnectionError, Status: ua.StatusBadTimeout}
	all := closeFailures(recs, []int{0, 2}, nil, f)
	require.Len(t, all, 2)
	assert.Equal(t, RunFailure{Endpoint: recs[2].Endpoint, Node: recs[2].NodeID, Failure: f}, all[1])

	some := closeFailures(recs, []int{0, 1, 3}, []ua.StatusCode{ua.StatusOK, ua.StatusBadInvalidState, ua.StatusBadNodeIDUnknown}, Failure{})
	require.Len(t, some, 1, "Bad_NodeIdUnknown is a closed endpoint")
	assert.Equal(t, "B", some[0].Endpoint.Connection)
	assert.Equal(t, Failure{FxError: uafx.FxErrorCloseConnectionError, Status: ua.StatusBadInvalidState}, some[0].Failure)
}
