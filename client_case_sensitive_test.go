// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestCaseSensitiveNodeIDsAndBrowseNames: the ConformanceUnit Address Space
// Client Base of OPC 10000-7 includes "treating BrowseNames and String
// NodeIds as case sensitive". "String identifiers are case sensitive. That
// is, Clients shall consider them case sensitive" (OPC 10000-3 §8.2.3), and
// the same holds for the string part of a BrowseName (OPC 10000-3 §5.2.4).
// Two Variables whose String NodeIds and BrowseNames differ only in case are
// read, written, browsed and resolved by path as two Nodes. The go-opcua
// server compares case sensitively too, so a third spelling matches neither;
// §5.2.4 allows a server to match BrowseNames in a request without case.
func TestCaseSensitiveNodeIDsAndBrowseNames(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	root, err := srv.Namespace(0)
	require.NoError(t, err)
	ns := server.NewNodeNameSpace(srv, "urn:test:case")
	folder := ns.Objects()
	root.Objects().AddRef(folder, id.HasComponent, true)
	upper := ns.AddNewVariableStringNode("Level", int32(1))
	lower := ns.AddNewVariableStringNode("level", int32(2))
	folder.AddRef(upper, id.HasComponent, true)
	folder.AddRef(lower, id.HasComponent, true)

	c := testutil.NewTestClient(t, url)
	ctx := context.Background()
	upperID := ua.NewStringNodeID(ns.ID(), "Level")
	lowerID := ua.NewStringNodeID(ns.ID(), "level")
	require.NotEqual(t, upperID.String(), lowerID.String())

	values, err := c.ReadValues(ctx, upperID, lowerID, ua.NewStringNodeID(ns.ID(), "LEVEL"))
	require.NoError(t, err)
	require.Equal(t, int32(1), values[0].Value.Value())
	require.Equal(t, int32(2), values[1].Value.Value())
	require.Equal(t, ua.StatusBadNodeIDUnknown, values[2].Status, "no Node has the NodeId in another case")

	status, err := c.WriteNodeValue(ctx, lowerID, int32(20))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, status)
	values, err = c.ReadValues(ctx, upperID, lowerID)
	require.NoError(t, err)
	require.Equal(t, int32(1), values[0].Value.Value(), "the write to level left Level alone")
	require.Equal(t, int32(20), values[1].Value.Value())

	children, err := c.Node(folder.ID()).Children(ctx, id.HasComponent, ua.NodeClassVariable)
	require.NoError(t, err)
	byName := map[string]string{}
	for _, child := range children {
		name, err := child.BrowseName(ctx)
		require.NoError(t, err)
		byName[name.Name] = child.ID.String()
	}
	require.Equal(t, map[string]string{"Level": upperID.String(), "level": lowerID.String()}, byName)

	for name, want := range map[string]*ua.NodeID{"Level": upperID, "level": lowerID} {
		got, err := c.Node(folder.ID()).TranslateBrowsePathInNamespaceToNodeID(ctx, ns.ID(), name)
		require.NoError(t, err, name)
		require.Equal(t, want.String(), got.String(), name)
	}
	_, err = c.Node(folder.ID()).TranslateBrowsePathInNamespaceToNodeID(ctx, ns.ID(), "LEVEL")
	require.ErrorIs(t, err, ua.StatusBadNoMatch, "no BrowseName in another case matches")
}
