// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// Operations whose decision is held in application code that the server
// runs between the decision and the effect: a value function, the update
// function of UpdateValue, the logger. See decision_binding_e2e_test.go.

// secured are the AccessRestrictions that a channel without security does
// not meet, for every service.
const secured = ua.AccessRestrictionTypeEncryptionRequired | ua.AccessRestrictionTypeApplyRestrictionsToBrowse

// The changes of the tests below: "secured" gives the Node AccessRestrictions
// bob's channel does not meet, "replaced" puts a Node with them in its place,
// "revoked" takes the Engineer role from bob.
var securedChanges = []string{"secured", "replaced", "revoked"}

// heldValue is what g holds as "value" in a value function.
func (x *decisionFix) heldValue(nid *ua.NodeID, v any) server.ValueFunc {
	return func() *ua.DataValue {
		x.g.check(context.Background(), "value", nid)
		return server.DataValueFromValue(v)
	}
}

// array adds the Variable "arr" in place of the one there is, an Int32 array
// that bob may read and write as Engineer, whose value [1 2 3] comes from the
// value function f, or is stored with f nil.
func (x *decisionFix) array(t *testing.T, f server.ValueFunc) *server.Node {
	t.Helper()
	return x.put(x.newArray(t, f))
}

// newArray is array without adding it.
func (x *decisionFix) newArray(t *testing.T, f server.ValueFunc) *server.Node {
	t.Helper()
	nid := ua.NewStringNodeID(x.f.ns.ID(), "arr")
	var n *server.Node
	if f != nil {
		n = server.NewVariableNode(nid, "arr", f)
	} else {
		n = server.NewVariableNode(nid, "arr", []int32{1, 2, 3})
	}
	lvl := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite)
	require.NoError(t, n.SetAttribute(ua.AttributeIDDataType, server.DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.Int32))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDValueRank, server.DataValueFromValue(int32(1))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(lvl)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, server.DataValueFromValue(lvl)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: bobAll})))
	return n
}

// changeSecured makes a change of securedChanges to n; replace returns the
// Node to put in its place, not added yet. It returns the Node with the
// NodeId of n then.
func (x *decisionFix) changeSecured(t *testing.T, kind string, n *server.Node, replace func() *server.Node) *server.Node {
	t.Helper()
	switch kind {
	case "secured":
		restrict(t, n, secured)
		return n
	case "replaced":
		r := replace()
		restrict(t, r, secured)
		x.put(r)
		require.NotSame(t, n, r)
		require.Same(t, r, x.f.srv.Node(n.ID()))
		return r
	}
	x.change(t, kind)
	return n
}

// A Write of a part of a value reads the value to merge the part into it.
// Without a decision point of the application the server decides by the
// AccessRestrictions and the RolePermissions; the read is held in the value
// function of the application. The part is written into no Node.
func TestDecisionBinding_WriteIndexRange(t *testing.T) {
	t.Parallel()
	for _, kind := range securedChanges {
		t.Run(kind, func(t *testing.T) {
			var arr *server.Node
			x := newDecisionFixWith(t, func(x *decisionFix) {
				arr = x.array(t, x.heldValue(ua.NewStringNodeID(x.f.ns.ID(), "arr"), []int32{1, 2, 3}))
			}, false)
			x.g.arm("value", arr.ID(), 0, "")
			var now *server.Node
			st := held(t, x, func() ua.StatusCode {
				ctx, cancel := testCtx()
				defer cancel()
				resp, err := x.bob.Write(ctx, &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{NodeID: arr.ID(), AttributeID: ua.AttributeIDValue, IndexRange: "0",
					Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant([]int32{9})}}}})
				require.NoError(t, err)
				return resp.Results[0]
			}, func() { now = x.changeSecured(t, kind, arr, func() *server.Node { return x.newArray(t, nil) }) })
			require.True(t, isBadStatus(st), "%v", st)
			require.Equal(t, []int32{1, 2, 3}, value(now))
			require.Equal(t, []int32{1, 2, 3}, value(arr))
		})
	}
}

// A call reads the InputArguments of the Method to check the arguments;
// without a decision point of the application the read is held in the value
// function of the application. The handler is not called.
func TestDecisionBinding_CallInputArguments(t *testing.T) {
	t.Parallel()
	for _, kind := range securedChanges {
		t.Run(kind, func(t *testing.T) {
			var args *ua.NodeID
			x := newDecisionFixWith(t, func(x *decisionFix) {
				args = ua.NewStringNodeID(x.f.ns.ID(), "m.args")
				p := server.NewVariableNode(args, "InputArguments", x.heldValue(args, []*ua.ExtensionObject{ua.NewExtensionObject(&ua.Argument{
					Name: "a", DataType: ua.NewNumericNodeID(0, id.Int32), ValueRank: -1})}))
				require.NoError(t, p.SetAttribute(ua.AttributeIDBrowseName, server.DataValueFromValue(&ua.QualifiedName{Name: "InputArguments"})))
				x.f.ns.AddNode(p)
				x.m.AddRef(p, id.HasProperty, true)
			}, false)
			require.Equal(t, ua.StatusOK, call(t, x.bob, x.f.ns.Objects().ID(), x.m.ID(), int32(1)).StatusCode)
			x.ran.Store(0)
			x.g.arm("value", args, 0, "")
			st := held(t, x, func() ua.StatusCode { return call(t, x.bob, x.f.ns.Objects().ID(), x.m.ID(), int32(1)).StatusCode }, func() {
				x.changeSecured(t, kind, x.m, func() *server.Node { return x.newMethod(t, ua.PermissionTypeBrowse|ua.PermissionTypeCall) })
			})
			require.True(t, isBadStatus(st), "%v", st)
			require.Zero(t, x.ran.Load())
		})
	}
}

// Browse without a decision point of the application, decided by the
// AccessRestrictions: the application secures the Node, or puts a secured one
// in its place, and adds a Reference to it while the read of the References
// is held at its Debug record. Neither Reference is returned.
func TestDecisionBinding_BrowseSecured(t *testing.T) {
	t.Parallel()
	for _, kind := range securedChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFixWith(t, nil, false)
			require.Len(t, x.browse(t, 0).References, 2)
			x.g.arm("log browse request", x.v.ID(), 0, "")
			res := held(t, x, func() *ua.BrowseResult { return x.browse(t, 0) }, func() {
				n := x.changeSecured(t, kind, x.v, func() *server.Node { return x.newVariable(t, 99, bobAll) })
				n.AddRef(x.f.ns.AddNewVariableStringNode("marker3", int32(0)), id.HasComponent, true)
			})
			require.True(t, isBadStatus(res.StatusCode), "%v", res.StatusCode)
			require.Empty(t, res.References)
		})
	}
}

// Server.UpdateValue in a Method handler, held in its update function: the
// value it returns is written into no Node.
func TestDecisionBinding_UpdateValue(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			var w *server.Node
			x := newDecisionFix(t, func(x *decisionFix) {
				w = x.f.node("w", ua.NodeClassMethod)
				x.f.ns.Objects().AddRef(w, id.HasComponent, true)
				x.f.srv.RegisterMethod(x.f.ns.Objects().ID(), w.ID(), func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
					return nil, x.f.srv.UpdateValue(ctx, x.v.ID(), func(*ua.Variant) (*ua.Variant, ua.StatusCode) {
						x.g.check(context.Background(), "update", x.v.ID())
						return ua.MustVariant(int32(7)), ua.StatusOK
					})
				})
			})
			x.g.arm("update", x.v.ID(), 0, "")
			var now *server.Node
			st := held(t, x, func() ua.StatusCode { return call(t, x.bob, x.f.ns.Objects().ID(), w.ID()).StatusCode }, func() { now = x.change(t, kind) })
			require.True(t, isBadStatus(st), "%v", st)
			require.NotEqual(t, int32(7), value(now))
			require.Equal(t, int32(42), value(x.v))
		})
	}
}

// eventHistoryPerms is what Engineer may do with the history of the events of
// the notifier "evh".
const eventHistoryPerms = ua.PermissionTypeBrowse | ua.PermissionTypeReadHistory | ua.PermissionTypeReceiveEvents |
	ua.PermissionTypeInsertHistory | ua.PermissionTypeModifyHistory | ua.PermissionTypeDeleteHistory

// historicalNotifier adds the notifier "evh", in place of the one there is,
// whose event history may be changed, on which Engineer has perms.
func (x *decisionFix) historicalNotifier(t *testing.T, perms ua.PermissionType) *server.Node {
	t.Helper()
	n := x.notifier(t, "evh", map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: perms})
	require.NoError(t, x.f.srv.EnableEventHistory(n.ID(), server.EventHistoryOptions{Writable: true}))
	if !x.h.EventsEnabled(n.ID()) {
		x.h.EnableEvents(n.ID(), 100) // the history stays that of the NodeId
	}
	return n
}

// The history of the events of a notifier is changed (an event inserted, or
// one deleted) while the decision is held: it is not changed.
func TestDecisionBinding_EventHistoryUpdate(t *testing.T) {
	t.Parallel()
	filter := ua.NewEventFilter().Select("EventId", "EventType", "Time", "Message", "Severity", "ReceiveTime").Build()
	for _, op := range []string{"insert", "delete"} {
		for _, kind := range heldChanges {
			t.Run(op+"/"+kind, func(t *testing.T) {
				var src *server.Node
				x := newDecisionFix(t, func(x *decisionFix) { src = x.historicalNotifier(t, eventHistoryPerms) })
				x.report(src, "recorded")
				ctx, cancel := testCtx()
				defer cancel()
				before := x.historyOf(t, src)
				require.Len(t, before, 1)
				x.g.arm("write", src.ID(), 0, "")
				st := held(t, x, func() ua.StatusCode {
					var resp *ua.HistoryUpdateResponse
					var err error
					switch op {
					case "insert":
						resp, err = x.bob.HistoryUpdateEvents(ctx, &ua.UpdateEventDetails{NodeID: src.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert, Filter: filter,
							EventData: []*ua.HistoryEventFieldList{{EventFields: []*ua.Variant{
								ua.MustVariant([]byte{9, 9, 9}), ua.MustVariant(ua.NewNumericNodeID(0, id.BaseEventType)), ua.MustVariant(x.t0.Add(time.Second)),
								ua.MustVariant(ua.NewLocalizedText("inserted")), ua.MustVariant(uint16(1)), ua.MustVariant(x.t0.Add(time.Second)),
							}}}})
					default:
						resp, err = x.bob.HistoryDeleteEvents(ctx, &ua.DeleteEventDetails{NodeID: src.ID(), EventIDs: [][]byte{before[0]}})
					}
					require.NoError(t, err)
					return resp.Results[0].StatusCode
				}, func() {
					if kind == "replaced" {
						x.historicalNotifier(t, ua.PermissionTypeBrowse|ua.PermissionTypeReadHistory)
						return
					}
					if kind == "restricted" {
						require.NoError(t, src.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: ua.PermissionTypeBrowse | ua.PermissionTypeReadHistory})))
						return
					}
					x.change(t, kind)
				})
				require.Equal(t, ua.StatusBadUserAccessDenied, st)
				require.Equal(t, before, x.historyOf(t, src))
			})
		}
	}
}

// historyOf returns the EventIds of the history of the events of src, from
// the Historian.
func (x *decisionFix) historyOf(t *testing.T, src *server.Node) [][]byte {
	t.Helper()
	server.Settle(x.f.srv)
	events, _, st := x.h.ReadEvents(src.ID(), x.t0.Add(-time.Hour), time.Now().Add(time.Hour), 100, nil, nil)
	require.Equal(t, ua.StatusOK, st)
	var out [][]byte
	for _, e := range events {
		out = append(out, e.EventID())
	}
	return out
}

// A change of another Node, its permissions or its incarnation, does not
// overtake a decision: the held operations are carried out.
func TestDecisionBinding_OtherNodeChanged(t *testing.T) {
	t.Parallel()
	x := newDecisionFix(t, nil)
	other := x.f.ns.AddNewVariableStringNode("other", int32(0))
	change := func() {
		require.NoError(t, other.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: 0})))
		x.f.ns.AddNewVariableStringNode("other", int32(1))
		x.f.ns.AddNewVariableStringNode("added", int32(2))
	}
	x.g.arm("read", x.v.ID(), 0, "")
	dv := held(t, x, func() *ua.DataValue { return accessRead(t, x.bob, x.v.ID(), ua.AttributeIDValue) }, change)
	require.Equal(t, ua.StatusOK, dv.Status)
	require.Equal(t, int32(42), dv.Value.Value())
	x.g.arm("write", x.v.ID(), 0, "")
	st := held(t, x, func() ua.StatusCode { return accessWrite(t, x.bob, x.v.ID(), ua.AttributeIDValue, int32(7)) }, change)
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, int32(7), value(x.v))
	x.g.arm("browse", x.v.ID(), 0, "")
	res := held(t, x, func() *ua.BrowseResult { return x.browse(t, 0) }, change)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Len(t, res.References, 2)
}
