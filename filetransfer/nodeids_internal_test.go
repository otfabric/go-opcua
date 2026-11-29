// SPDX-License-Identifier: MIT

package filetransfer

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/ua"
)

// TestOtherServers: the Methods, Properties and entries of another server are
// not the Nodes of this one with the same NodeId (OPC 10000-4 §7.16).
func TestOtherServers(t *testing.T) {
	obj, far, near := ua.NewStringNodeID(1, "obj"), ua.NewStringNodeID(1, "far"), ua.NewStringNodeID(1, "near")
	farType := testutil.BrowseRef("F", near, 0, id.FileType)
	farType.TypeDefinition.ServerIndex = 1
	refs := []*ua.ReferenceDescription{testutil.BrowseRef("Size", far, 1, id.FileType), farType, testutil.BrowseRef("Size", near, 0, id.FileType)}
	require.Equal(t, near, newResolver(testutil.NewBrowseClient(t, map[string][]*ua.ReferenceDescription{obj.String(): refs}), obj).method(context.Background(), "Size"))
	var got []Entry
	for _, r := range refs {
		if e, ok := entryOf(r); ok {
			got = append(got, e)
		}
	}
	require.Equal(t, []Entry{{NodeID: near, Name: "Size"}}, got)
	reads, names := infoReads(refs)
	require.Equal(t, []string{"Size"}, names)
	require.Equal(t, near, reads[0].NodeID)
}
