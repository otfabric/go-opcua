// SPDX-License-Identifier: MIT

package remote_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/pubsub/remote"
	"github.com/otfabric/go-opcua/ua"
)

// TestOtherServers: the components of another server are not the Nodes of this
// one with the same NodeId (OPC 10000-4 §7.16).
func TestOtherServers(t *testing.T) {
	conn, far, near := ua.NewStringNodeID(1, "conn"), ua.NewStringNodeID(1, "far"), ua.NewStringNodeID(1, "near")
	farType := testutil.BrowseRef("farType", near, 0, id.WriterGroupType)
	farType.TypeDefinition.ServerIndex = 1
	otherType := testutil.BrowseRef("otherType", near, 0, 0)
	otherType.TypeDefinition = ua.NewExpandedNodeID(ua.NewNumericNodeID(1, id.WriterGroupType), "", 0)
	r := remote.New(testutil.NewBrowseClient(t, map[string][]*ua.ReferenceDescription{
		conn.String(): {
			testutil.BrowseRef("wg", far, 1, id.WriterGroupType), farType, otherType,
			testutil.BrowseRef("rg", near, 0, id.ReaderGroupType), testutil.BrowseRef("wg", near, 0, id.WriterGroupType),
			testutil.BrowseRef("Status", far, 1, 0), testutil.BrowseRef("Status", ua.NewNumericNodeID(0, id.ServerNamespaceArray), 0, 0),
		},
	}))
	ctx := context.Background()
	got, err := r.WriterGroups(ctx, conn)
	require.NoError(t, err)
	require.Equal(t, []remote.Component{{NodeID: near, Name: "wg"}}, got)
	v, err := r.Property(ctx, conn, "Status")
	require.NoError(t, err)
	require.NotEmpty(t, v.Value().([]string))
}
