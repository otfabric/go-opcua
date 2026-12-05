// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// A decision of the AccessController holds for the session, its user and
// Roles, the permissions and the Node as they were when it was asked. These
// tests hold one decision on a channel, change one of them, let the decision
// allow the operation and check that the operation is refused and that the
// Node now holding the NodeId is not touched. No sleeps: the channels order
// the steps, and the timeouts only bound how long a broken test waits.

// heldDecision is an AccessController that allows everything. Once armed, it
// holds the check of one kind ("read", "write", "browse", "call", "event" for
// the source node of an event) of one node, after skip such checks, and only
// on a call stack with frame (if not ""). As the slog.Handler of a server
// without it as AccessController, it holds the Debug record "log <message>"
// whose node_id is the node.
type heldDecision struct {
	server.DefaultAccessController
	mu               sync.Mutex
	kind, frame      string
	node             *ua.NodeID
	skip             int
	entered, release chan struct{}
}

func (g *heldDecision) arm(kind string, node *ua.NodeID, skip int, frame string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.kind, g.node, g.skip, g.frame = kind, node, skip, frame
}

func onStack(frame string) bool {
	pc := make([]uintptr, 64)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, frame) {
			return true
		}
		if !more {
			return false
		}
	}
}

func (g *heldDecision) check(kind string, n *ua.NodeID) {
	g.mu.Lock()
	hit := g.kind == kind && g.node.Equal(n) && (g.frame == "" || onStack(g.frame))
	if hit && g.skip > 0 {
		g.skip--
		hit = false
	} else if hit {
		g.kind = ""
	}
	g.mu.Unlock()
	if hit {
		g.entered <- struct{}{}
		<-g.release
	}
}

func (g *heldDecision) CheckRead(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	g.check("read", n)
	return ua.StatusOK
}

func (g *heldDecision) CheckWrite(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	g.check("write", n)
	return ua.StatusOK
}

func (g *heldDecision) CheckBrowse(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	g.check("browse", n)
	return ua.StatusOK
}

func (g *heldDecision) CheckCall(_ context.Context, _ *server.Session, n *ua.NodeID) ua.StatusCode {
	g.check("call", n)
	return ua.StatusOK
}

func (g *heldDecision) CheckReceiveEventsFrom(_ context.Context, _ *server.Session, _, source *ua.NodeID) ua.StatusCode {
	g.check("event", source)
	return ua.StatusOK
}

func (g *heldDecision) Enabled(context.Context, slog.Level) bool { return true }
func (g *heldDecision) WithAttrs([]slog.Attr) slog.Handler       { return g }
func (g *heldDecision) WithGroup(string) slog.Handler            { return g }

func (g *heldDecision) Handle(_ context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if n, ok := a.Value.Any().(*ua.NodeID); ok && a.Key == "node_id" {
			g.check("log "+r.Message, n)
			return false
		}
		return true
	})
	return nil
}

// bobAll is what bob's Engineer role may do with the Variable.
const bobAll = ua.PermissionTypeBrowse | ua.PermissionTypeRead | ua.PermissionTypeWrite |
	ua.PermissionTypeReadHistory | ua.PermissionTypeInsertHistory | ua.PermissionTypeCall

// decisionFix is a server whose RoleSet grants bob the Engineer role, the only
// role that may use the Variable v ("secret", 42, with a history) and call the
// Method m of the Objects folder. alice is SecurityAdmin and may write the
// RolePermissions of m.
type decisionFix struct {
	f     *enforcement
	g     *heldDecision
	v, m  *server.Node
	h     *server.Historian
	t0    time.Time
	ran   atomic.Int32 // calls of the handler of m
	bob   *opcua.Client
	alice *opcua.Client
}

func rolePermissions(perms map[ua.WellKnownRole]ua.PermissionType) *ua.DataValue {
	var eos []*ua.ExtensionObject
	for r, p := range perms {
		eos = append(eos, ua.NewExtensionObject(&ua.RolePermissionType{RoleID: r.NodeID(), Permissions: p}))
	}
	return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(eos)}
}

// put adds n, whose attributes are set, below the Objects folder: a Node
// that replaces another is seen with them at once, so that only the Node
// changes, not the permissions.
func (x *decisionFix) put(n *server.Node) *server.Node {
	x.f.ns.AddNode(n)
	x.f.ns.Objects().AddRef(n, id.HasComponent, true)
	return n
}

// variable adds the Variable "secret" with value, in place of the one there
// is, on which Engineer has perms.
func (x *decisionFix) variable(t *testing.T, value int32, perms ua.PermissionType) *server.Node {
	t.Helper()
	return x.put(x.newVariable(t, value, perms))
}

// newVariable is variable without adding it.
func (x *decisionFix) newVariable(t *testing.T, value int32, perms ua.PermissionType) *server.Node {
	t.Helper()
	n := server.NewVariableNode(ua.NewStringNodeID(x.f.ns.ID(), "secret"), "secret", value)
	lvl := byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite | ua.AccessLevelTypeHistoryRead | ua.AccessLevelTypeHistoryWrite)
	require.NoError(t, n.SetAttribute(ua.AttributeIDAccessLevel, server.DataValueFromValue(lvl)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDUserAccessLevel, server.DataValueFromValue(lvl)))
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: perms})))
	return n
}

// method adds the Method "m", in place of the one there is, on which Engineer
// has perms.
func (x *decisionFix) method(t *testing.T, perms ua.PermissionType) *server.Node {
	t.Helper()
	return x.put(x.newMethod(t, perms))
}

// newNode returns a Node of class with the name in the namespace of the test.
func (x *decisionFix) newNode(name string, class ua.NodeClass) *server.Node {
	return server.NewNode(ua.NewStringNodeID(x.f.ns.ID(), name), server.Attributes{
		ua.AttributeIDNodeClass:  server.DataValueFromValue(uint32(class)),
		ua.AttributeIDBrowseName: server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: x.f.ns.ID(), Name: name}),
	}, nil, nil)
}

// newMethod is method without adding it.
func (x *decisionFix) newMethod(t *testing.T, perms ua.PermissionType) *server.Node {
	t.Helper()
	n := x.newNode("m", ua.NodeClassMethod)
	require.NoError(t, n.SetAttribute(ua.AttributeIDWriteMask, server.DataValueFromValue(uint32(ua.AttributeWriteMaskRolePermissions))))
	require.NoError(t, n.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{
		ua.RoleEngineer:      perms,
		ua.RoleSecurityAdmin: ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeWriteRolePermissions,
	})))
	return n
}

func newDecisionFix(t *testing.T, setup func(*decisionFix)) *decisionFix {
	t.Helper()
	return newDecisionFixWith(t, setup, true)
}

// newDecisionFixWith is newDecisionFix; without controller the server has the
// DefaultAccessController and the heldDecision as its logger. opts are added.
func newDecisionFixWith(t *testing.T, setup func(*decisionFix), controller bool, opts ...server.Option) *decisionFix {
	t.Helper()
	x := &decisionFix{g: &heldDecision{entered: make(chan struct{}), release: make(chan struct{})}, t0: time.Now().Add(-time.Minute).Truncate(time.Millisecond)}
	newEnforcement(t, func(f *enforcement) {
		x.f = f
		require.NoError(t, f.srv.RoleSet().AddIdentity(ua.RoleEngineer.NodeID(), bobRule()))
		x.v = x.variable(t, 42, bobAll)
		for _, name := range []string{"marker1", "marker2"} {
			x.v.AddRef(f.ns.AddNewVariableStringNode(name, int32(0)), id.HasComponent, true)
		}
		x.m = x.method(t, ua.PermissionTypeBrowse|ua.PermissionTypeCall)
		f.srv.RegisterMethod(f.ns.Objects().ID(), x.m.ID(), func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
			x.ran.Add(1)
			return nil, ua.StatusOK
		})
		x.h = server.NewHistorian()
		x.h.EnableNode(x.v.ID(), 100)
		x.h.RecordValue(x.v.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp | ua.DataValueServerTimestamp,
			Value: ua.MustVariant(int32(42)), SourceTimestamp: x.t0, ServerTimestamp: x.t0})
		f.srv.SetHistorian(x.h)
		if setup != nil {
			setup(x)
		}
	}, append(opts, x.how(controller), server.WithRoleManagement(server.RoleManagement{}))...)
	x.bob = x.f.client(t, "bob")
	x.alice = x.f.secured(t, signAndEncrypt, "alice")
	return x
}

// how has x.g decide as the AccessController, or log for the server.
func (x *decisionFix) how(controller bool) server.Option {
	if controller {
		return server.WithAccessController(x.g)
	}
	return server.WithSlogLogger(slog.New(x.g))
}

func testCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

// held runs op, waits for the armed check, runs change, releases the check
// and returns what op returned.
func held[T any](t *testing.T, x *decisionFix, op func() T, change func()) T {
	t.Helper()
	out := make(chan T, 1)
	go func() { out <- op() }()
	select {
	case <-x.g.entered:
	case r := <-out:
		t.Fatalf("the check was not reached: %v", r)
	}
	change()
	x.g.release <- struct{}{}
	return <-out
}

// The changes made while a decision is held.
var heldChanges = []string{"replaced", "revoked", "restricted"}

// change makes a change: "replaced" puts another Variable (99, on which
// Engineer may only browse) in place of v, "revoked" has the application take
// the Engineer role from bob (RemoveIdentity), "restricted" has it leave
// Engineer only Browse on v (RolePermissions). It returns the Variable that
// has the NodeId of v then.
func (x *decisionFix) change(t *testing.T, kind string) *server.Node {
	t.Helper()
	switch kind {
	case "replaced":
		n := x.variable(t, 99, ua.PermissionTypeBrowse)
		require.True(t, n.ID().Equal(x.v.ID()))
		require.NotSame(t, x.v, x.f.srv.Node(x.v.ID()))
		return n
	case "revoked":
		require.NoError(t, x.f.srv.RoleSet().RemoveIdentity(ua.RoleEngineer.NodeID(), bobRule()))
		return x.v
	case "restricted":
		require.NoError(t, x.v.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: ua.PermissionTypeBrowse})))
		return x.v
	}
	t.Fatalf("unknown change %q", kind)
	return nil
}

func value(n *server.Node) any {
	dv := n.Value()
	if dv == nil || dv.Value == nil {
		return nil
	}
	return dv.Value.Value()
}

func TestDecisionBinding_Read(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			require.Equal(t, int32(42), accessRead(t, x.bob, x.v.ID(), ua.AttributeIDValue).Value.Value())
			x.g.arm("read", x.v.ID(), 0, "")
			dv := held(t, x, func() *ua.DataValue { return accessRead(t, x.bob, x.v.ID(), ua.AttributeIDValue) }, func() { x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, dv.Status)
			require.True(t, dv.Value == nil || dv.Value.Value() == nil, "no value")
		})
	}
}

// The Engineer role is removed with the RemoveIdentity Method of the RoleSet,
// and the removal is in force for a new Read of bob before the held one goes
// on: the held one is refused as well.
func TestDecisionBinding_ReadRoleSetMethod(t *testing.T) {
	t.Parallel()
	x := newDecisionFix(t, nil)
	bob2 := x.f.client(t, "bob")
	x.g.arm("read", x.v.ID(), 0, "")
	var removed ua.StatusCode
	var other *ua.DataValue
	dv := held(t, x, func() *ua.DataValue { return accessRead(t, x.bob, x.v.ID(), ua.AttributeIDValue) }, func() {
		removed = call(t, x.alice, ua.RoleEngineer.NodeID(), ua.NewNumericNodeID(0, id.WellKnownRoleEngineerRemoveIdentity), ua.NewExtensionObject(bobRule())).StatusCode
		other = accessRead(t, bob2, x.v.ID(), ua.AttributeIDValue)
	})
	require.Equal(t, ua.StatusOK, removed)
	require.Equal(t, ua.StatusBadUserAccessDenied, other.Status)
	require.Equal(t, ua.StatusBadUserAccessDenied, dv.Status)
	require.True(t, dv.Value == nil || dv.Value.Value() == nil, "no value")
}

func TestDecisionBinding_Write(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			x.g.arm("write", x.v.ID(), 0, "")
			var now *server.Node
			st := held(t, x, func() ua.StatusCode { return accessWrite(t, x.bob, x.v.ID(), ua.AttributeIDValue, int32(7)) }, func() { now = x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.NotEqual(t, int32(7), value(now))
			require.Equal(t, int32(42), value(x.v))
		})
	}
}

// Server.WriteValue in a Method handler, which runs while other requests are
// served.
func TestDecisionBinding_WriteValue(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			var w *server.Node
			x := newDecisionFix(t, func(x *decisionFix) {
				w = x.f.node("w", ua.NodeClassMethod)
				x.f.ns.Objects().AddRef(w, id.HasComponent, true)
				x.f.srv.RegisterMethod(x.f.ns.Objects().ID(), w.ID(), func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
					return nil, x.f.srv.WriteValue(ctx, x.v.ID(), ua.MustVariant(int32(7)))
				})
			})
			x.g.arm("write", x.v.ID(), 0, "")
			var now *server.Node
			st := held(t, x, func() ua.StatusCode { return call(t, x.bob, x.f.ns.Objects().ID(), w.ID()).StatusCode }, func() { now = x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.NotEqual(t, int32(7), value(now))
			require.Equal(t, int32(42), value(x.v))
		})
	}
}

// Server.ReadValue in a Method handler.
func TestDecisionBinding_ReadValue(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			var r *server.Node
			var got atomic.Value
			x := newDecisionFix(t, func(x *decisionFix) {
				r = x.f.node("r", ua.NodeClassMethod)
				x.f.ns.Objects().AddRef(r, id.HasComponent, true)
				x.f.srv.RegisterMethod(x.f.ns.Objects().ID(), r.ID(), func(ctx context.Context, _, _ *ua.NodeID, _ []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
					dv, st := x.f.srv.ReadValue(ctx, x.v.ID())
					if dv != nil && dv.Value != nil {
						got.Store(dv.Value.Value())
					}
					return nil, st
				})
			})
			x.g.arm("read", x.v.ID(), 0, "")
			st := held(t, x, func() ua.StatusCode { return call(t, x.bob, x.f.ns.Objects().ID(), r.ID()).StatusCode }, func() { x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.Nil(t, got.Load())
		})
	}
}

// A Write that a ValueWriter takes is checked again when the writer is about
// to be called.
func TestDecisionBinding_ValueWriter(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			var written atomic.Int32
			x := newDecisionFix(t, func(x *decisionFix) {
				x.v.SetValueWriter(func(_ context.Context, w *server.ValueWrite) ua.StatusCode {
					written.Add(1)
					return ua.StatusOK
				})
			})
			// The first check is that of the Write service, the second the
			// one before the writer is called.
			x.g.arm("write", x.v.ID(), 1, "")
			st := held(t, x, func() ua.StatusCode { return accessWrite(t, x.bob, x.v.ID(), ua.AttributeIDValue, int32(7)) }, func() { x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.Zero(t, written.Load())
		})
	}
}

func (x *decisionFix) historyValues(t *testing.T) []any {
	t.Helper()
	res, err := x.h.ReadRaw(x.v.ID(), x.t0.Add(-time.Hour), time.Now().Add(time.Hour), 100, false, nil)
	require.NoError(t, err)
	var out []any
	if res.HistoryData != nil {
		for _, dv := range res.HistoryData.Value.(*ua.HistoryData).DataValues {
			out = append(out, dv.Value.Value())
		}
	}
	return out
}

func TestDecisionBinding_HistoryUpdate(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			x.g.arm("write", x.v.ID(), 0, "")
			st := held(t, x, func() ua.StatusCode {
				ctx, cancel := testCtx()
				defer cancel()
				resp, err := x.bob.HistoryUpdateData(ctx, &ua.UpdateDataDetails{NodeID: x.v.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert,
					UpdateValues: []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(int32(7)), SourceTimestamp: x.t0.Add(time.Second)}}})
				require.NoError(t, err)
				return resp.Results[0].StatusCode
			}, func() { x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.Equal(t, []any{int32(42)}, x.historyValues(t))
		})
	}
}

func TestDecisionBinding_HistoryRead(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			x.g.arm("read", x.v.ID(), 0, "")
			res := held(t, x, func() *ua.HistoryReadResult {
				ctx, cancel := testCtx()
				defer cancel()
				resp, err := x.bob.HistoryReadRawModified(ctx, []*ua.HistoryReadValueID{{NodeID: x.v.ID()}}, &ua.ReadRawModifiedDetails{
					StartTime: x.t0.Add(-time.Hour), EndTime: time.Now().Add(time.Hour), NumValuesPerNode: 100})
				require.NoError(t, err)
				return resp.Results[0]
			}, func() { x.change(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
			require.True(t, res.HistoryData == nil || res.HistoryData.Value == nil)
		})
	}
}

// A call is made only while what it was authorized for holds: the Roles of
// the session, the RolePermissions of the Method, which the application or an
// administrator changes, and the Method node itself.
func TestDecisionBinding_Call(t *testing.T) {
	t.Parallel()
	changes := map[string]func(t *testing.T, x *decisionFix){
		"revoked": func(t *testing.T, x *decisionFix) { x.change(t, "revoked") },
		"permissions": func(t *testing.T, x *decisionFix) {
			require.NoError(t, x.m.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: ua.PermissionTypeBrowse})))
		},
		"administrator": func(t *testing.T, x *decisionFix) {
			perms := []*ua.ExtensionObject{
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleEngineer.NodeID(), Permissions: ua.PermissionTypeBrowse}),
				ua.NewExtensionObject(&ua.RolePermissionType{RoleID: ua.RoleSecurityAdmin.NodeID(), Permissions: ua.PermissionTypeBrowse | ua.PermissionTypeReadRolePermissions | ua.PermissionTypeWriteRolePermissions}),
			}
			require.Equal(t, ua.StatusOK, accessWrite(t, x.alice, x.m.ID(), ua.AttributeIDRolePermissions, perms))
		},
		"replaced": func(t *testing.T, x *decisionFix) {
			n := x.method(t, ua.PermissionTypeBrowse)
			require.True(t, n.ID().Equal(x.m.ID()))
		},
	}
	for kind, change := range changes {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			require.Equal(t, ua.StatusOK, call(t, x.bob, x.f.ns.Objects().ID(), x.m.ID()).StatusCode)
			x.ran.Store(0)
			x.g.arm("call", x.m.ID(), 0, "")
			st := held(t, x, func() ua.StatusCode { return call(t, x.bob, x.f.ns.Objects().ID(), x.m.ID()).StatusCode }, func() { change(t, x) })
			require.Equal(t, ua.StatusBadUserAccessDenied, st)
			require.Zero(t, x.ran.Load())
		})
	}
}

// The values of a MonitoredItem are checked again when they are put into a
// Publish response; the check that is held is that one.
func TestDecisionBinding_MonitoredItemPublish(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			ctx, cancel := testCtx()
			defer cancel()
			ch := make(chan *opcua.PublishNotificationData, 64)
			sub, err := x.bob.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 20 * time.Millisecond}, ch)
			require.NoError(t, err)
			resp, err := sub.Monitor(ctx, ua.TimestampsToReturnBoth, opcua.NewMonitoredItemCreateRequestWithDefaults(x.v.ID(), ua.AttributeIDValue, 1))
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, resp.Results[0].StatusCode)
			next := func() *ua.DataValue {
				t.Helper()
				for {
					select {
					case n := <-ch:
						require.NoError(t, n.Error)
						if dc, ok := n.Value.(*ua.DataChangeNotification); ok && len(dc.MonitoredItems) > 0 {
							return dc.MonitoredItems[0].Value
						}
					case <-ctx.Done():
						t.Fatal("no data change notification")
					}
				}
			}
			require.Equal(t, int32(42), next().Value.Value())

			x.g.arm("read", x.v.ID(), 0, "withoutDenied")
			require.NoError(t, x.v.SetAttribute(ua.AttributeIDValue, server.DataValueFromValue(int32(43))))
			x.f.srv.ChangeNotification(x.v.ID())
			<-x.g.entered
			x.change(t, kind)
			x.g.release <- struct{}{}
			dv := next()
			require.Equal(t, ua.StatusBadUserAccessDenied, dv.Status)
			require.True(t, dv.Value == nil || dv.Value.Value() == nil, "no value")
		})
	}
}

func (x *decisionFix) browse(t *testing.T, max uint32) *ua.BrowseResult {
	t.Helper()
	ctx, cancel := testCtx()
	defer cancel()
	resp, err := x.bob.Browse(ctx, &ua.BrowseRequest{RequestedMaxReferencesPerNode: max, NodesToBrowse: []*ua.BrowseDescription{{
		NodeID: x.v.ID(), BrowseDirection: ua.BrowseDirectionForward, ReferenceTypeID: ua.NewNumericNodeID(0, id.HasComponent),
		IncludeSubtypes: true, ResultMask: uint32(ua.BrowseResultMaskAll)}}})
	require.NoError(t, err)
	return resp.Results[0]
}

// The Variable that replaces v has no RolePermissions for Engineer at all, so
// that bob may not browse it.
func (x *decisionFix) changeBrowse(t *testing.T, kind string) {
	t.Helper()
	switch kind {
	case "restricted":
		require.NoError(t, x.v.SetAttribute(ua.AttributeIDRolePermissions, rolePermissions(map[ua.WellKnownRole]ua.PermissionType{ua.RoleEngineer: 0})))
		return
	case "revoked":
		x.change(t, kind)
		return
	}
	n := x.variable(t, 99, 0)
	n.AddRef(x.f.ns.AddNewVariableStringNode("marker3", int32(0)), id.HasComponent, true)
}

func TestDecisionBinding_Browse(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			require.Len(t, x.browse(t, 0).References, 2)
			x.g.arm("browse", x.v.ID(), 0, "")
			res := held(t, x, func() *ua.BrowseResult { return x.browse(t, 0) }, func() { x.changeBrowse(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
			require.Empty(t, res.References)
		})
	}
}

func TestDecisionBinding_BrowseNext(t *testing.T) {
	t.Parallel()
	for _, kind := range heldChanges {
		t.Run(kind, func(t *testing.T) {
			x := newDecisionFix(t, nil)
			first := x.browse(t, 1)
			require.Len(t, first.References, 1)
			require.NotEmpty(t, first.ContinuationPoint)
			x.g.arm("browse", x.v.ID(), 0, "")
			res := held(t, x, func() *ua.BrowseResult {
				ctx, cancel := testCtx()
				defer cancel()
				resp, err := x.bob.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{first.ContinuationPoint}})
				require.NoError(t, err)
				return resp.Results[0]
			}, func() { x.changeBrowse(t, kind) })
			require.Equal(t, ua.StatusBadUserAccessDenied, res.StatusCode)
			require.Empty(t, res.References)
		})
	}
}

// TestDecisionBinding_BrowseNextOtherNode: the References left of a Browse
// are not continued for another Node with the NodeId browsed.
func TestDecisionBinding_BrowseNextOtherNode(t *testing.T) {
	t.Parallel()
	x := newDecisionFix(t, nil)
	first := x.browse(t, 1)
	require.NotEmpty(t, first.ContinuationPoint)
	x.changeBrowse(t, "replaced")
	ctx, cancel := testCtx()
	defer cancel()
	resp, err := x.bob.BrowseNext(ctx, &ua.BrowseNextRequest{ContinuationPoints: [][]byte{first.ContinuationPoint}})
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadUserAccessDenied, resp.Results[0].StatusCode)
	require.Empty(t, resp.Results[0].References)
}
