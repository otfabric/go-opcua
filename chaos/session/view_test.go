// SPDX-License-Identifier: MIT

package session

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestBrowseViewWhileNodesChange browses a folder in a View, a few References
// at a time, while other sessions add Nodes to the folder and delete them, and
// add and delete References that lead out of the View. "Only the References of
// the nodesToBrowse that are defined for that View are returned" (OPC 10000-4
// §5.9.2.2): none of those, also not on a later page, and each Node that
// stays exactly once.
func TestBrowseViewWhileNodesChange(t *testing.T) {
	const static, outside, perPage = 25, 10, 4
	var ns *server.NodeNameSpace
	var view, folder *server.Node
	_, url := conformkit.NewServerPrepared(t, func(srv *server.Server) {
		ns = server.NewNodeNameSpace(srv, "urn:chaos:session:view")
		root, err := srv.Namespace(0)
		require.NoError(t, err)
		root.Objects().AddRef(ns.Objects(), id.HasComponent, true)
		object := func(name string) *server.Node {
			n := server.NewFolderNode(ua.NewStringNodeID(ns.ID(), name), name)
			ns.AddNode(n)
			return n
		}
		view, folder = object("view"), object("folder")
		view.SetNodeClass(ua.NodeClassView)
		views := srv.Node(ua.NewNumericNodeID(0, id.ViewsFolder))
		views.AddRef(view, id.Organizes, true)
		view.AddRef(folder, id.Organizes, true)
		for i := range static {
			folder.AddRef(object(fmt.Sprintf("in%02d", i)), id.Organizes, true)
		}
		for i := range outside {
			ns.Objects().AddRef(object(fmt.Sprintf("out%02d", i)), id.Organizes, true)
		}
	}, server.EnableNodeManagement(), testutil.AdminRoles(), server.WithAccessController(server.DefaultAccessController{}))

	wd := chaoskit.NewWatchdog(t)
	defer wd.Close()
	var sink chaoskit.ErrSink
	stop := make(chan struct{})
	sid := func(name string) *ua.NodeID { return ua.NewStringNodeID(ns.ID(), name) }

	// page checks the References of one page.
	page := func(seen map[string]int, r *ua.BrowseResult) error {
		if r.StatusCode != ua.StatusOK {
			return fmt.Errorf("status %v", r.StatusCode)
		}
		if len(r.References) > perPage {
			return fmt.Errorf("a page of %d References", len(r.References))
		}
		for _, ref := range r.References {
			if strings.HasPrefix(ref.BrowseName.Name, "out") {
				return fmt.Errorf("%s is not in the View", ref.BrowseName.Name)
			}
			if seen[ref.BrowseName.Name]++; seen[ref.BrowseName.Name] > 1 {
				return fmt.Errorf("%s was returned twice", ref.BrowseName.Name)
			}
		}
		return nil
	}
	browse := func(c *opcua.Client, v *ua.ViewDescription) error {
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		seen := map[string]int{}
		resp, err := c.Browse(ctx, &ua.BrowseRequest{View: v, RequestedMaxReferencesPerNode: perPage,
			NodesToBrowse: []*ua.BrowseDescription{{
				NodeID: folder.ID(), BrowseDirection: ua.BrowseDirectionForward,
				ReferenceTypeID: ua.NewTwoByteNodeID(0), ResultMask: uint32(ua.BrowseResultMaskAll),
			}}})
		if err != nil {
			return err
		}
		r := resp.Results[0]
		for pages := 0; ; pages++ {
			if err := page(seen, r); err != nil {
				return fmt.Errorf("page %d: %w", pages, err)
			}
			if len(r.ContinuationPoint) == 0 {
				break
			}
			next, err := c.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{r.ContinuationPoint}})
			if err != nil {
				return err
			}
			r = next.Results[0]
		}
		for i := range static {
			if n := seen[fmt.Sprintf("in%02d", i)]; n != 1 {
				return fmt.Errorf("in%02d was returned %d times", i, n)
			}
		}
		return nil
	}

	var readers, mutators sync.WaitGroup
	var browses, changes atomic.Int64
	for i := range 4 {
		c := conformkit.NewClient(t, url)
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := wd.Do("browse", func() error { return browse(c, &ua.ViewDescription{ViewID: view.ID()}) }); err != nil {
					sink.Addf("browse of client %d: %v", i, err)
					return
				}
				browses.Add(1)
			}
		})
	}
	references := func(c *opcua.Client, out *ua.NodeID, add bool) error {
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		var st ua.StatusCode
		if add {
			resp, err := c.AddReferences(ctx, &ua.AddReferencesRequest{ReferencesToAdd: []*ua.AddReferencesItem{{
				SourceNodeID: folder.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.AssociatedWith),
				IsForward: true, TargetNodeID: ua.NewExpandedNodeID(out, "", 0), TargetNodeClass: ua.NodeClassObject,
			}}})
			if err != nil {
				return err
			}
			st = resp.Results[0]
		} else {
			resp, err := c.DeleteReferences(ctx, &ua.DeleteReferencesRequest{ReferencesToDelete: []*ua.DeleteReferencesItem{{
				SourceNodeID: folder.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.AssociatedWith),
				IsForward: true, TargetNodeID: ua.NewExpandedNodeID(out, "", 0), DeleteBidirectional: true,
			}}})
			if err != nil {
				return err
			}
			st = resp.Results[0]
		}
		if st != ua.StatusOK {
			return fmt.Errorf("add %t: %w", add, st)
		}
		return nil
	}
	nodes := func(c *opcua.Client, name string) error {
		ctx, cancel := chaoskit.OpCtx()
		defer cancel()
		add, err := c.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
			ParentNodeID: ua.NewExpandedNodeID(folder.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
			RequestedNewNodeID: ua.NewExpandedNodeID(sid(name), "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: ns.ID(), Name: name},
			NodeClass: ua.NodeClassObject, TypeDefinition: ua.NewNumericExpandedNodeID(0, id.FolderType),
		}}})
		if err != nil {
			return err
		}
		if st := add.Results[0].StatusCode; st != ua.StatusOK {
			return fmt.Errorf("add %s: %w", name, st)
		}
		// The new Node is in the View at once, and not any more once deleted.
		in := func() (bool, error) {
			resp, err := c.Browse(ctx, &ua.BrowseRequest{View: &ua.ViewDescription{ViewID: view.ID()},
				NodesToBrowse: []*ua.BrowseDescription{{NodeID: sid(name), BrowseDirection: ua.BrowseDirectionInverse,
					ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes), ResultMask: uint32(ua.BrowseResultMaskAll)}}})
			if err != nil {
				return false, err
			}
			return resp.Results[0].StatusCode == ua.StatusOK && len(resp.Results[0].References) == 1, nil
		}
		if ok, err := in(); err != nil || !ok {
			return fmt.Errorf("%s is not in the View (%v)", name, err)
		}
		del, err := c.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: []*ua.DeleteNodesItem{{NodeID: sid(name), DeleteTargetReferences: true}}})
		if err != nil {
			return err
		}
		if del.Results[0] != ua.StatusOK {
			return fmt.Errorf("delete %s: %w", name, del.Results[0])
		}
		if ok, err := in(); err != nil || ok {
			return fmt.Errorf("%s is still in the View (%v)", name, err)
		}
		return nil
	}
	for i := range 3 {
		c := conformkit.NewClient(t, url)
		mutators.Go(func() {
			for n := range 25 {
				out := sid(fmt.Sprintf("out%02d", 3*(n%3)+i)) // of this client alone
				err := wd.Do("change", func() error {
					if err := references(c, out, true); err != nil {
						return err
					}
					if err := nodes(c, fmt.Sprintf("dyn%d-%d", i, n)); err != nil {
						return err
					}
					return references(c, out, false)
				})
				if err != nil {
					sink.Addf("change %d of client %d: %v", n, i, err)
					return
				}
				changes.Add(1)
				// The browsers keep up.
				from := browses.Load()
				chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return browses.Load() > from || sink.Len() > 0 })
			}
		})
	}
	wd.Wait("the changes", &mutators)
	close(stop)
	wd.Wait("the browsers", &readers)
	sink.Report(t)
	t.Logf("%d changes, %d browses", changes.Load(), browses.Load())

	// The folder is as it was.
	c := conformkit.NewClient(t, url)
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	refs, err := c.BrowseAll(ctx, folder.ID())
	require.NoError(t, err)
	require.Len(t, refs, static)
}
