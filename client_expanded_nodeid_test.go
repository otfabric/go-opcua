// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
	"github.com/stretchr/testify/require"
)

// uriServer answers Browse, BrowseNext and TranslateBrowsePathsToNodeIds with
// ExpandedNodeIds that have a NamespaceUri, which the go-opcua server never
// does.
type uriServer struct {
	fakeTypes
	root []*ua.ReferenceDescription // of the ObjectsFolder
	next []*ua.ReferenceDescription // by BrowseNext
}

func uriRef(name string, e *ua.ExpandedNodeID) *ua.ReferenceDescription {
	return &ua.ReferenceDescription{
		ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes), IsForward: true, NodeID: e,
		BrowseName: &ua.QualifiedName{Name: name}, DisplayName: &ua.LocalizedText{}, NodeClass: ua.NodeClassObject,
		TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 4001), "urn:test:fake", 0),
	}
}

func (s *uriServer) browse(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	req := r.(*ua.BrowseRequest)
	res := &ua.BrowseResponse{ResponseHeader: s.header(req)}
	for _, d := range req.NodesToBrowse {
		br := &ua.BrowseResult{}
		if d.NodeID.Equal(ua.NewNumericNodeID(0, id.ObjectsFolder)) {
			br.References = s.root
			if s.next != nil {
				br.ContinuationPoint = []byte{1}
			}
		} else if d.NodeID.Namespace() == 0 {
			br.StatusCode = ua.StatusBadNodeIDUnknown
		}
		res.Results = append(res.Results, br)
	}
	return res, nil
}

func (s *uriServer) browseNext(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	return &ua.BrowseNextResponse{ResponseHeader: s.header(r), Results: []*ua.BrowseResult{{References: s.next}}}, nil
}

func (s *uriServer) translate(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
	return &ua.TranslateBrowsePathsToNodeIDsResponse{ResponseHeader: s.header(r), Results: []*ua.BrowsePathResult{{
		Targets: []*ua.BrowsePathTarget{
			{TargetID: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 7), "urn:test:other", 0), RemainingPathIndex: 0xFFFFFFFF},
			{TargetID: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 8), "urn:test:other", 3), RemainingPathIndex: 1},
		},
	}}}, nil
}

func (s *uriServer) client(t *testing.T) *Client {
	t.Helper()
	srv, err := server.New(server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EndPoint("localhost", 0))
	require.NoError(t, err)
	srv.RegisterHandler(id.ReadRequestEncodingDefaultBinary, s.read)
	srv.RegisterHandler(id.BrowseRequestEncodingDefaultBinary, s.browse)
	srv.RegisterHandler(id.BrowseNextRequestEncodingDefaultBinary, s.browseNext)
	srv.RegisterHandler(id.TranslateBrowsePathsToNodeIDsRequestEncodingDefaultBinary, s.translate)
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return dynClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()))
}

// An ExpandedNodeId with a NamespaceUri is the NodeId with the index of that
// URI in the NamespaceArray (Part 6 §5.2.2.10: "the NamespaceIndex inside the
// NodeId shall be ignored").
//
// Regression: the node with the NamespaceIndex of the NodeId was followed.
func TestExpandedNodeID_Followed(t *testing.T) {
	uri := func(n *ua.NodeID) *ua.ExpandedNodeID { return ua.NewExpandedNodeID(n, "urn:test:fake", 0) }
	unknown := ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5), "urn:gone", 0)
	remote := ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 5), "urn:test:fake", 1)
	s := &uriServer{
		fakeTypes: *newFakeTypes(),
		root: []*ua.ReferenceDescription{
			uriRef("twobyte", uri(ua.NewTwoByteNodeID(5))),
			uriRef("string", uri(ua.NewStringNodeID(1, "x"))),
			uriRef("local", ua.NewNumericExpandedNodeID(1, 5)),
		},
		next: []*ua.ReferenceDescription{
			uriRef("guid", uri(ua.NewGUIDNodeID(0, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"))),
			uriRef("unknown", unknown),
			uriRef("remote", remote),
		},
	}
	c := s.client(t)
	ctx := context.Background()
	require.Equal(t, fakeNamespaces, c.Namespaces())
	local := []*ua.NodeID{
		ua.NewNumericNodeID(2, 5), ua.NewStringNodeID(2, "x"), ua.NewNumericNodeID(1, 5),
		ua.NewGUIDNodeID(2, "72962B91-FA75-4AE6-8D28-B404DC7DAF63"),
	}
	objects := c.Node(ua.NewNumericNodeID(0, id.ObjectsFolder))

	refs, err := objects.References(ctx, id.HierarchicalReferences, ua.BrowseDirectionForward, ua.NodeClassAll, true)
	require.NoError(t, err)
	require.Len(t, refs, 6)
	for i, want := range local {
		require.True(t, want.Equal(refs[i].NodeID.NodeID), "%v", refs[i].NodeID)
		require.Empty(t, refs[i].NodeID.NamespaceURI)
		require.False(t, refs[i].NodeID.HasNamespaceURI())
	}
	for _, r := range refs {
		require.True(t, ua.NewNumericNodeID(2, 4001).Equal(r.TypeDefinition.NodeID))
	}
	// As the server sent them.
	require.Equal(t, "urn:gone", refs[4].NodeID.NamespaceURI)
	require.Equal(t, uint32(5), refs[4].NodeID.NodeID.IntID())
	require.Equal(t, "urn:test:fake", refs[5].NodeID.NamespaceURI)
	require.Equal(t, uint32(1), refs[5].NodeID.ServerIndex)

	nodes, err := objects.ReferencedNodes(ctx, 0, ua.BrowseDirectionForward, 0, true)
	require.NoError(t, err)
	for i, want := range local {
		require.True(t, want.Equal(nodes[i].ID))
	}
	td, err := objects.TypeDefinition(ctx)
	require.NoError(t, err)
	require.True(t, local[0].Equal(td))

	// The walk follows the local ones, and takes neither of the others for
	// one of them.
	var walked []string
	for r, err := range objects.WalkLimitDedup(ctx, -1) {
		require.NoError(t, err)
		walked = append(walked, r.Ref.BrowseName.Name)
	}
	require.Equal(t, []string{"twobyte", "string", "local", "guid", "unknown", "remote"}, walked)
	all, err := objects.BrowseWithDepth(ctx, BrowseWithDepthOptions{MaxDepth: -1, IncludeSubtypes: true})
	require.NoError(t, err)
	require.Len(t, all, 6)

	for name, resolve := range map[string]func() (*ua.NodeID, error){
		"node": func() (*ua.NodeID, error) {
			return objects.TranslateBrowsePathsToNodeIDs(ctx, []*ua.QualifiedName{{Name: "x"}})
		},
		"client": func() (*ua.NodeID, error) {
			res, err := c.TranslateBrowsePathsToNodeIDs(ctx, &ua.TranslateBrowsePathsToNodeIDsRequest{BrowsePaths: []*ua.BrowsePath{{StartingNode: objects.ID, RelativePath: &ua.RelativePath{}}}})
			if err != nil {
				return nil, err
			}
			require.Equal(t, uint32(3), res.Results[0].Targets[1].TargetID.ServerIndex)
			require.Equal(t, "urn:test:other", res.Results[0].Targets[1].TargetID.NamespaceURI)
			return res.Results[0].Targets[0].TargetID.NodeID, nil
		},
	} {
		n, err := resolve()
		require.NoError(t, err)
		require.True(t, ua.NewNumericNodeID(3, 7).Equal(n), "%s: %v", name, n)
	}

	// An id of the application.
	require.True(t, ua.NewNumericNodeID(3, 70000).Equal(c.NodeFromExpandedNodeID(ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 70000), "urn:test:other", 0)).ID))
	require.True(t, ua.NewNumericNodeID(0, 5).Equal(c.NodeFromExpandedNodeID(unknown).ID))
	require.True(t, ua.NewNumericNodeID(0, 5).Equal(c.NodeFromExpandedNodeID(remote).ID))
	require.True(t, ua.NewNumericNodeID(1, 5).Equal(c.NodeFromExpandedNodeID(ua.NewNumericExpandedNodeID(1, 5)).ID))
	// A new NamespaceArray gives new indexes.
	c.setNamespaces([]string{fakeNamespaces[0], fakeNamespaces[2]})
	require.True(t, ua.NewNumericNodeID(1, 5).Equal(c.NodeFromExpandedNodeID(uri(ua.NewTwoByteNodeID(5))).ID))
}

// What a server may leave out of a response.
func TestExpandedNodeID_Absent(t *testing.T) {
	c := &Client{}
	c.localizeReferences([]*ua.BrowseResult{nil, {References: []*ua.ReferenceDescription{nil, {}}}})
	c.localizeTargets([]*ua.BrowsePathResult{nil, {Targets: []*ua.BrowsePathTarget{nil, {}}}})
	for _, e := range []*ua.ExpandedNodeID{nil, {}, {NamespaceURI: "urn:x"}} {
		n, ok := c.localNodeID(e)
		require.False(t, ok)
		require.Nil(t, n)
		require.Nil(t, localTarget(e))
		c.localize(&e)
	}
	require.Nil(t, localTarget(ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "", 2)))
	require.Nil(t, localTarget(ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "urn:x", 0)))
	n := ua.NewNumericNodeID(0, 1)
	require.Same(t, n, localTarget(ua.NewExpandedNodeID(n, "", 0)))
}
