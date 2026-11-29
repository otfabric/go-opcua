// SPDX-License-Identifier: MIT

package uafx

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/ua"
)

// TestOtherServers: the Nodes of another server are not those of this one with
// the same NodeId (OPC 10000-4 §7.16).
func TestOtherServers(t *testing.T) {
	typ, far, near := ua.NewStringNodeID(1, "type"), ua.NewStringNodeID(1, "far"), ua.NewStringNodeID(1, "near")
	refs := []*ua.ReferenceDescription{testutil.BrowseRef("x", far, 1, 1), testutil.BrowseRef("x", near, 0, 1)}
	refs[1].TypeDefinition.ServerIndex = 1
	in := &inspector{c: testutil.NewBrowseClient(t, map[string][]*ua.ReferenceDescription{typ.String(): refs, far.String(): refs[:1]}), lim: Limits{}.withDefaults(), r: &Report{}}
	ctx := context.Background()
	n, err := in.supertype(ctx, typ)
	require.NoError(t, err)
	require.Equal(t, near, n)
	n, err = in.supertype(ctx, far)
	require.NoError(t, err)
	require.Nil(t, n)
	got, err := in.browse(ctx, typ, 0, 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, near, got[0].NodeID.NodeID)
	require.Len(t, index(refs), 1)
	require.Equal(t, near, index(refs).get(0, "x").NodeID.NodeID)
	require.Nil(t, nodeOf(refs[1]).TypeDefinition)
}
