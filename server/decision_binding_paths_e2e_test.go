// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// More operations whose decision is held while the Node, the Roles of the
// session or the permissions change (see decision_binding_e2e_test.go).

// eventPerms is what Engineer may do with the event source.
const eventPerms = ua.PermissionTypeBrowse | ua.PermissionTypeRead | ua.PermissionTypeReadHistory | ua.PermissionTypeReceiveEvents

// eventSource adds the Object "src", in place of the one there is: an
// EventNotifier for Subscriptions and the history, on which Engineer has
// perms. Operator, which bob has as well, has nothing.
func (x *decisionFix) eventSource(t *testing.T, perms ua.PermissionType) *server.Node {
	t.Helper()
	return x.notifier(t, "src", map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: perms})
}

func (x *decisionFix) notifier(t *testing.T, name string, perms map[ua.WellKnownRole]ua.PermissionType) *server.Node {
	t.Helper()
	n := x.newNode(name, ua.NodeClassObject)
	bits := byte(ua.EventNotifierTypeSubscribeToEvents | ua.EventNotifierTypeHistoryRead)
	require.NoError(t, n.SetAttribute(ua.AttributeIDEventNotifier, server.DataValueFromValue(bits)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(perms)))
	return x.put(n)
}

// changeSource makes a change of kind (heldChanges) to the event source src:
// "replaced" puts an Object in its place on which Engineer may only browse.
func (x *decisionFix) changeSource(t *testing.T, src *server.Node, kind string) {
	t.Helper()
	switch kind {
	case "replaced":
		n := x.eventSource(t, ua.PermissionTypeBrowse)
		require.NotSame(t, src, n)
	case "restricted":
		require.NoError(t, src.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: ua.PermissionTypeBrowse})))
	default:
		x.change(t, kind)
	}
}

func (x *decisionFix) report(src *server.Node, msg string) {
	x.f.srv.ReportEvent(&server.BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), SourceNode: src.ID(),
		SourceName: "src", Message: ua.NewLocalizedText(msg), Severity: 100})
}

// eventMessages subscribes bob to the events of the notifiers and returns
// the Messages of the events he receives, in order, from a channel.
func (x *decisionFix) eventMessages(t *testing.T, ctx context.Context, notifiers ...*server.Node) <-chan string {
	t.Helper()
	ch := make(chan *opcua.PublishNotificationData, 64)
	sub, err := x.bob.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, ch)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = sub.Cancel(context.Background()) })
	for i, n := range notifiers {
		res, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, &ua.MonitoredItemCreateRequest{
			ItemToMonitor:  &ua.ReadValueID{NodeID: n.ID(), AttributeID: ua.AttributeIDEventNotifier},
			MonitoringMode: ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: uint32(i + 1), QueueSize: 10, DiscardOldest: true,
				Filter: ua.NewExtensionObject(ua.NewEventFilter().Select("Message").Build())},
		})
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	}
	out := make(chan string, 64)
	go func() {
		for {
			select {
			case n := <-ch:
				if l, ok := n.Value.(*ua.EventNotificationList); ok {
					for _, e := range l.Events {
						if lt, ok := e.EventFields[0].Value().(*ua.LocalizedText); ok {
							out <- lt.Text
						}
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

func nextMessage(t *testing.T, ctx context.Context, msgs <-chan string) string {
	t.Helper()
	select {
	case m := <-msgs:
		return m
	case <-ctx.Done():
		t.Fatal("no event")
		return ""
	}
}

// An event is checked again when it is put into a Publish response; the
// check held is that one. An event of another source that bob may receive,
// reported once the check went on, comes in the next response: the held one
// would come before it.
func TestDecisionBinding_EventPublish(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			var src, mark *server.Node
			x := newDecisionFix(t, func(x *decisionFix) {
				src = x.eventSource(t, eventPerms)
				mark = x.notifier(t, "mark", map[ua.WellKnownRole]ua.PermissionType{ua.RoleOperator: eventPerms})
			})
			ctx, cancel := testCtx()
			defer cancel()
			msgs := x.eventMessages(t, ctx, src, mark)
			x.report(src, "before")
			require.Equal(t, "before", nextMessage(t, ctx, msgs))

			x.g.arm("event", src.ID(), 0, "publishing an event")
			x.report(src, "held")
			<-x.g.entered
			x.changeSource(t, src, kind)
			x.g.release <- struct{}{}
			x.report(mark, "after")
			require.Equal(t, "after", nextMessage(t, ctx, msgs))
		})
	}
}

// historyEvents reads the event history of src for bob.
func (x *decisionFix) historyEvents(t *testing.T, src *server.Node) *ua.HistoryReadResult {
	t.Helper()
	ctx, cancel := testCtx()
	defer cancel()
	res, err := x.bob.HistoryReadEvent(ctx, []*ua.HistoryReadValueID{{NodeID: src.ID()}}, &ua.ReadEventDetails{
		NumValuesPerNode: 10, StartTime: x.t0.Add(-time.Hour), EndTime: time.Now().Add(time.Hour),
		Filter: ua.NewEventFilter().Select("Message").Build()})
	require.NoError(t, err)
	return res.Results[0]
}

func eventCount(r *ua.HistoryReadResult) int {
	if r.HistoryData == nil {
		return 0
	}
	if h, ok := r.HistoryData.Value.(*ua.HistoryEvent); ok {
		return len(h.Events)
	}
	return 0
}

// The history of the events of a notifier: the decision about the notifier
// ("read", node) and that about each event ("event") hold until the events
// are returned. bob may receive the events as Operator as well; the changes
// take only the ReadHistory permission of the notifier from Engineer.
func TestDecisionBinding_EventHistoryRead(t *testing.T) {
	t.Parallel()
	receive := ua.PermissionTypeBrowse | ua.PermissionTypeReceiveEvents
	perms := func(engineer ua.PermissionType) map[ua.WellKnownRole]ua.PermissionType {
		return map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: engineer, ua.RoleOperator: receive}
	}
	for _, check := range []string{"read", "event"} {
		for _, kind := range heldChanges {
			t.Run(check+"/"+kind, func(t *testing.T) {
				var src *server.Node
				x := newDecisionFix(t, func(x *decisionFix) {
					src = x.notifier(t, "src", perms(eventPerms))
					x.h.EnableEvents(src.ID(), 100)
				})
				x.report(src, "recorded")
				// The history is written off the goroutine that reported it.
				require.Eventually(t, func() bool { return eventCount(x.historyEvents(t, src)) == 1 }, 10*time.Second, 5*time.Millisecond)
				x.g.arm(check, src.ID(), 0, "readEventHistory")
				res := held(t, x, func() *ua.HistoryReadResult { return x.historyEvents(t, src) }, func() {
					switch kind {
					case "replaced":
						x.notifier(t, "src", perms(receive))
					case "restricted":
						require.NoError(t, src.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(perms(receive))))
					default:
						x.change(t, kind)
					}
				})
				require.Zero(t, eventCount(res), "%v", res.StatusCode)
			})
		}
	}
}

// translate follows the path from v to the child name for bob.
func (x *decisionFix) translate(t *testing.T, name string) *ua.BrowsePathResult {
	t.Helper()
	ctx, cancel := testCtx()
	defer cancel()
	resp, err := x.bob.TranslateBrowsePathsToNodeIDs(ctx, &ua.TranslateBrowsePathsToNodeIDsRequest{BrowsePaths: []*ua.BrowsePath{{
		StartingNode: x.v.ID(), RelativePath: &ua.RelativePath{Elements: []*ua.RelativePathElement{{
			ReferenceTypeID: ua.NewNumericNodeID(0, id.HierarchicalReferences), IncludeSubtypes: true,
			TargetName: &ua.QualifiedName{NamespaceIndex: x.f.ns.ID(), Name: name}}}}}}})
	require.NoError(t, err)
	return resp.Results[0]
}

// The path from the starting Node is followed while the decision about it
// holds, from the Node it was made for: not into a child of another Node
// with its NodeId.
func TestDecisionBinding_TranslateBrowsePath(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			child := "marker1"
			if kind == "replaced" {
				child = "marker3" // a child of the replacement only
			}
			require.Equal(t, ua.StatusGood, x.translate(t, "marker1").StatusCode)
			x.g.arm("browse", x.v.ID(), 0, "translatePath")
			res := held(t, x, func() *ua.BrowsePathResult { return x.translate(t, child) }, func() { x.changeBrowse(t, kind) })
			require.NotEqual(t, ua.StatusGood, res.StatusCode)
			require.Empty(t, res.Targets)
		})
	}
}

// Browse without a decision point of the application: the server decides by
// the RolePermissions, and the application changes the Node or the Roles
// meanwhile. The References are those of the Node the decision was about,
// and returned while it holds. The stop is the Debug record of the read of
// the References.
func TestDecisionBinding_BrowseNative(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFixWith(t, nil, false)
			require.Len(t, x.browse(t, 0).References, 2)
			x.g.arm("log browse request", x.v.ID(), 0, "")
			res := held(t, x, func() *ua.BrowseResult { return x.browse(t, 0) }, func() { x.changeBrowse(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
			require.Empty(t, res.References)
		})
	}
}

// A Reference describes the Node that has its target NodeId now: one put in
// place of the target it was made to, which bob may not see, has its own
// BrowseName, DisplayName and NodeClass, and paths follow its BrowseName.
func TestDecisionBinding_ReplacedTarget(t *testing.T) {
	t.Parallel()
	for _, controller := range []bool{true, false} {
		x := newDecisionFixWith(t, func(x *decisionFix) {
			hid := server.NewFolderNode(ua.NewStringNodeID(x.f.ns.ID(), "hid"), "OldSecret")
			x.f.ns.AddNode(hid)
			require.NoError(t, hid.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleSecurityAdmin: ua.PermissionTypeBrowse})))
			x.v.AddRef(hid, id.HasComponent, true)
		}, controller)
		require.Len(t, x.browse(t, 0).References, 2, "hid is not seen")
		x.f.ns.AddNode(server.NewVariableNode(ua.NewStringNodeID(x.f.ns.ID(), "hid"), "NewPublic", int32(0)))

		var names []string
		for _, r := range x.browse(t, 0).References {
			names = append(names, r.BrowseName.Name)
			if r.NodeID.NodeID.StringID() == "hid" {
				require.Equal(t, "NewPublic", r.DisplayName.Text)
				require.Equal(t, ua.NodeClassVariable, r.NodeClass)
			}
		}
		require.ElementsMatch(t, []string{"marker1", "marker2", "NewPublic"}, names, "controller=%v", controller)
		require.Equal(t, ua.StatusBadNoMatch, x.translate(t, "OldSecret").StatusCode)
		require.Equal(t, ua.StatusGood, x.translate(t, "NewPublic").StatusCode)
	}
}

// The References left of a Browse describe their targets as BrowseNext finds
// them: a target replaced in the meantime by a Node that bob may see is
// described as that Node, never as the one it replaced, which bob may not see.
func TestDecisionBinding_BrowseNextReplacedTarget(t *testing.T) {
	t.Parallel()
	for _, controller := range []bool{true, false} {
		x := newDecisionFixWith(t, func(x *decisionFix) {
			hid := server.NewFolderNode(ua.NewStringNodeID(x.f.ns.ID(), "hid"), "OldSecret")
			require.NoError(t, hid.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleSecurityAdmin: ua.PermissionTypeBrowse})))
			x.f.ns.AddNode(hid)
			x.v.AddRef(hid, id.HasComponent, true)
		}, controller)
		first := x.browse(t, 1)
		require.Len(t, first.References, 1)
		require.NotEmpty(t, first.ContinuationPoint)
		x.f.ns.AddNode(server.NewVariableNode(ua.NewStringNodeID(x.f.ns.ID(), "hid"), "NewPublic", int32(0)))
		names := []string{first.References[0].BrowseName.Name}
		cp := first.ContinuationPoint
		for len(cp) > 0 {
			ctx, cancel := testCtx()
			resp, err := x.bob.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{cp}})
			cancel()
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
			for _, r := range resp.Results[0].References {
				names = append(names, r.BrowseName.Name)
				if r.NodeID.NodeID.StringID() == "hid" {
					require.Equal(t, "NewPublic", r.DisplayName.Text)
					require.Equal(t, ua.NodeClassVariable, r.NodeClass)
				}
			}
			cp = resp.Results[0].ContinuationPoint
		}
		require.NotContains(t, names, "OldSecret", "controller=%v", controller)
		require.Contains(t, names, "NewPublic", "controller=%v", controller)
	}
}

// QueryFirst returns the Value of v while the decision to read it holds, and
// of the Node it was made for.
func TestDecisionBinding_Query(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFixWith(t, nil, true, server.WithQuery(true))
			query := func() []any {
				ctx, cancel := testCtx()
				defer cancel()
				resp, err := x.bob.QueryFirst(ctx, &ua.QueryFirstRequest{NodeTypes: []*ua.NodeTypeDescription{{
					TypeDefinitionNode: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.BaseDataVariableType), "", 0),
					DataToReturn:       []*ua.QueryDataDescription{{AttributeID: ua.AttributeIDValue}},
				}}})
				require.NoError(t, err)
				var out []any
				for _, ds := range resp.QueryDataSets {
					if ds.NodeID != nil && ds.NodeID.NodeID.Equal(x.v.ID()) {
						for _, v := range ds.Values {
							out = append(out, v.Value())
						}
					}
				}
				return out
			}
			require.Equal(t, []any{int32(42)}, query())
			x.g.arm("read", x.v.ID(), 0, "readStatus")
			got := held(t, x, query, func() { x.change(t, kind) })
			require.NotContains(t, got, int32(42))
			require.NotContains(t, got, int32(99))
		})
	}
}

// nmPerms is what Engineer may do with the folder "nm".
const nmPerms = ua.PermissionTypeBrowse | ua.PermissionTypeAddReference | ua.PermissionTypeRemoveReference | ua.PermissionTypeDeleteNode

// nmFix is a decisionFix with node management and the folder "nm" below the
// Objects folder, with the child marker1; Engineer has nmPerms on it.
type nmFix struct {
	*decisionFix
	nm, marker1, marker2 *server.Node
}

func newNMFix(t *testing.T) *nmFix {
	t.Helper()
	x := &nmFix{}
	x.decisionFix = newDecisionFixWith(t, func(d *decisionFix) {
		x.decisionFix = d
		x.marker1 = d.f.ns.AddNewVariableStringNode("nm1", int32(0))
		x.marker2 = d.f.ns.AddNewVariableStringNode("nm2", int32(0))
		x.nm = x.folder(t, nmPerms)
		x.nm.AddRef(x.marker1, id.HasComponent, true)
	}, true, server.EnableNodeManagement())
	return x
}

func (x *nmFix) folder(t *testing.T, perms ua.PermissionType) *server.Node {
	t.Helper()
	n := server.NewFolderNode(ua.NewStringNodeID(x.f.ns.ID(), "nm"), "nm")
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: perms})))
	x.f.ns.AddNode(n)
	x.f.ns.Objects().AddRef(n, id.Organizes, true)
	return n
}

// change makes a change of kind to nm, and returns the Node with its NodeId
// then: "replaced" puts a folder in its place on which Engineer may only
// browse, with the child marker1 as well.
func (x *nmFix) change(t *testing.T, kind string) *server.Node {
	t.Helper()
	switch kind {
	case "replaced":
		n := x.folder(t, ua.PermissionTypeBrowse)
		n.AddRef(x.marker1, id.HasComponent, true)
		return n
	case "restricted":
		require.NoError(t, x.nm.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: ua.PermissionTypeBrowse})))
		return x.nm
	}
	x.decisionFix.change(t, kind)
	return x.nm
}

// has reports whether n has a forward Reference to target.
func has(n, target *server.Node) bool { return hasID(n, target.ID()) }

func hasID(n *server.Node, target *ua.NodeID) bool {
	for _, r := range server.NodeReferences(n) {
		if r != nil && r.IsForward && r.NodeID != nil && r.NodeID.NodeID.Equal(target) {
			return true
		}
	}
	return false
}

// nmHeld runs a node management operation of bob whose CheckWrite of nm (the
// node it changes) is held while kind changes nm, and returns its result
// and the Node with the NodeId of nm then.
func (x *nmFix) held(t *testing.T, kind string, op func(context.Context) ua.StatusCode) (ua.StatusCode, *server.Node) {
	t.Helper()
	x.g.arm("write", x.nm.ID(), 0, "NodeManagementService).allowed")
	var now *server.Node
	st := held(t, x.decisionFix, func() ua.StatusCode {
		ctx, cancel := testCtx()
		defer cancel()
		return op(ctx)
	}, func() { now = x.change(t, kind) })
	return st, now
}

func TestDecisionBinding_AddNodes(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newNMFix(t)
			added := ua.NewStringNodeID(x.f.ns.ID(), "added")
			st, now := x.held(t, kind, func(ctx context.Context) ua.StatusCode {
				resp, err := x.bob.AddNodes(ctx, &ua.AddNodesRequest{NodesToAdd: []*ua.AddNodesItem{{
					ParentNodeID: ua.NewExpandedNodeID(x.nm.ID(), "", 0), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes),
					RequestedNewNodeID: ua.NewExpandedNodeID(added, "", 0), BrowseName: &ua.QualifiedName{NamespaceIndex: x.f.ns.ID(), Name: "added"},
					NodeClass: ua.NodeClassObject, NodeAttributes: ua.NewExtensionObject(nil),
					TypeDefinition: ua.NewExpandedNodeID(ua.NewNumericNodeID(0, id.FolderType), "", 0)}}})
				require.NoError(t, err)
				return resp.Results[0].StatusCode
			})
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.Nil(t, x.f.srv.Node(added))
			require.False(t, hasID(x.nm, added))
			require.False(t, hasID(now, added))
		})
	}
}

func TestDecisionBinding_DeleteNodes(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newNMFix(t)
			st, now := x.held(t, kind, func(ctx context.Context) ua.StatusCode {
				resp, err := x.bob.DeleteNodes(ctx, &ua.DeleteNodesRequest{NodesToDelete: []*ua.DeleteNodesItem{{NodeID: x.nm.ID()}}})
				require.NoError(t, err)
				return resp.Results[0]
			})
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.Same(t, now, x.f.srv.Node(x.nm.ID()), "not deleted")
		})
	}
}

func TestDecisionBinding_AddReferences(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newNMFix(t)
			st, now := x.held(t, kind, func(ctx context.Context) ua.StatusCode {
				resp, err := x.bob.AddReferences(ctx, &ua.AddReferencesRequest{ReferencesToAdd: []*ua.AddReferencesItem{{
					SourceNodeID: x.nm.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.Organizes), IsForward: true,
					TargetNodeID: ua.NewExpandedNodeID(x.marker2.ID(), "", 0), TargetNodeClass: ua.NodeClassVariable}}})
				require.NoError(t, err)
				return resp.Results[0]
			})
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.False(t, has(x.nm, x.marker2))
			require.False(t, has(now, x.marker2))
		})
	}
}

func TestDecisionBinding_DeleteReferences(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newNMFix(t)
			st, now := x.held(t, kind, func(ctx context.Context) ua.StatusCode {
				resp, err := x.bob.DeleteReferences(ctx, &ua.DeleteReferencesRequest{ReferencesToDelete: []*ua.DeleteReferencesItem{{
					SourceNodeID: x.nm.ID(), ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent), IsForward: true,
					TargetNodeID: ua.NewExpandedNodeID(x.marker1.ID(), "", 0)}}})
				require.NoError(t, err)
				return resp.Results[0]
			})
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.True(t, has(x.nm, x.marker1))
			require.True(t, has(now, x.marker1))
		})
	}
}
