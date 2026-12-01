// SPDX-License-Identifier: MIT

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// TestBrowseReferenceTypesOnce: Browse resolves the subtypes of the
// ReferenceType once, not for each reference of the node.
func TestBrowseReferenceTypesOnce(t *testing.T) {
	srv := newTestServer()
	ns, err := srv.Namespace(0)
	require.NoError(t, err)
	browse := func(typ *ua.NodeID) float64 {
		bd := &ua.BrowseDescription{
			NodeID: ua.NewNumericNodeID(0, id.PropertyType), BrowseDirection: ua.BrowseDirectionBoth,
			ReferenceTypeID: typ, IncludeSubtypes: true,
			NodeClassMask: uint32(ua.NodeClassView), ResultMask: uint32(ua.BrowseResultMaskAll),
		}
		return testing.AllocsPerRun(1, func() { require.Empty(t, ns.Browse(bd).References) })
	}
	references := float64(len(srv.Node(ua.NewNumericNodeID(0, id.PropertyType)).allRefs()))
	require.Greater(t, references, 1000.0)
	require.Less(t, browse(ua.NewNumericNodeID(0, id.References)), browse(nil)+10*references)
}
