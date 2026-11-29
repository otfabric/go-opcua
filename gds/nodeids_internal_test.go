// SPDX-License-Identifier: MIT

package gds

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestOtherServers: the Nodes of another server are not those of this one with
// the same NodeId (OPC 10000-4 §7.16).
func TestOtherServers(t *testing.T) {
	folder := ua.NewNumericNodeID(0, id.ServerConfigurationCertificateGroups)
	far, near, list := ua.NewStringNodeID(1, "far"), ua.NewStringNodeID(1, "near"), ua.NewStringNodeID(1, "list")
	c := testutil.NewBrowseClient(t, map[string][]*ua.ReferenceDescription{
		folder.String(): {testutil.BrowseRef("Far", far, 1, id.CertificateGroupType), testutil.BrowseRef("Near", near, 0, id.CertificateGroupType)},
		far.String():    {testutil.BrowseRef("TrustList", list, 0, id.TrustListType)},
		near.String():   {testutil.BrowseRef("TrustList", list, 0, id.TrustListType), testutil.BrowseRef("TrustList", far, 1, id.TrustListType)},
		list.String():   {testutil.BrowseRef("Open", far, 1, 0), testutil.BrowseRef("Open", near, 0, 0)},
	})
	g := New(c)
	ctx := context.Background()
	groups, err := g.CertificateGroups(ctx)
	require.NoError(t, err)
	require.Equal(t, []CertificateGroup{{Name: "Near", Group: near, TrustList: list}}, groups)
	m, err := g.method(ctx, list, "Open", id.FileTypeOpen)
	require.NoError(t, err)
	require.Equal(t, near, m)
}
