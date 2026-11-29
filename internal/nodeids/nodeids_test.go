// SPDX-License-Identifier: MIT

package nodeids

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

func TestLocal(t *testing.T) {
	n := ua.NewNumericNodeID(2, 7)
	require.Nil(t, Local(nil))
	require.Nil(t, Local(&ua.ExpandedNodeID{}))
	require.Nil(t, Local(ua.NewExpandedNodeID(n, "", 1)), "a Node of another Server")
	require.Nil(t, Local(ua.NewExpandedNodeID(n, "urn:x", 0)), "an unknown namespace")
	require.Same(t, n, Local(ua.NewExpandedNodeID(n, "", 0)))
}

func TestTarget(t *testing.T) {
	n := ua.NewNumericNodeID(2, 7)
	require.Nil(t, Target(nil))
	require.Nil(t, Target(&ua.ReferenceDescription{}))
	require.Nil(t, Target(&ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(n, "", 1)}))
	require.Same(t, n, Target(&ua.ReferenceDescription{NodeID: ua.NewExpandedNodeID(n, "", 0)}))
}
