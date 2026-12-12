// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// viewEvents is a server with the View "view", which has the EventNotifier bit,
// a ViewVersion (1) and the Object a, which has a NodeVersion as b, out of the
// View, has.
type viewEvents struct {
	t                *testing.T
	s                *Server
	ns               *NodeNameSpace
	view, a, b       *Node
	version          *Node
	atView, atServer *viewRecorder
}

// viewEvent is an event of a viewRecorder.
type viewEvent struct {
	eventID string
	typ     uint32
	source  string
	name    string
	verbs   map[string]ua.ModelChangeStructureVerbMask
	sem     []string
}

// viewRecorder is an event item on a notifier.
type viewRecorder struct {
	s    *Server
	item *MonitoredItem
}

func recordEvents(s *Server, itemID uint32, notifier *ua.NodeID) *viewRecorder {
	// The events of the updates before the recorder are not its.
	s.modelJournal().waitIdle()
	item := &MonitoredItem{ID: itemID, Sub: &Subscription{shutdown: make(chan struct{})}, isEvent: true, evQueueSize: 100, Mode: ua.MonitoringModeReporting,
		Req: &ua.MonitoredItemCreateRequest{
			ItemToMonitor:       &ua.ReadValueID{NodeID: notifier, AttributeID: ua.AttributeIDEventNotifier},
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1},
		}}
	emi := &EventMonitoredItem{}
	for _, f := range []string{"EventId", "EventType", "SourceNode", "SourceName", "Changes"} {
		emi.SelectClauses = append(emi.SelectClauses, &ua.SimpleAttributeOperand{BrowsePath: []*ua.QualifiedName{{Name: f}}, AttributeID: ua.AttributeIDValue})
	}
	s.eventItems.register(itemID, emi)
	s.MonitoredItemService.Mu.Lock()
	s.MonitoredItemService.Nodes[notifier.String()] = append(s.MonitoredItemService.Nodes[notifier.String()], item)
	s.MonitoredItemService.Mu.Unlock()
	return &viewRecorder{s: s, item: item}
}

func (r *viewRecorder) take() []viewEvent {
	// The events of the updates so far are delivered by the journal.
	r.s.modelJournal().waitIdle()
	r.item.Sub.evMu.Lock()
	defer r.item.Sub.evMu.Unlock()
	var out []viewEvent
	for _, q := range r.item.events {
		f := q.ef.EventFields
		ev := viewEvent{
			eventID: string(f[0].Value().([]byte)),
			typ:     f[1].Value().(*ua.NodeID).IntID(),
			source:  f[2].Value().(*ua.NodeID).String(),
			name:    f[3].Value().(string),
		}
		eos, _ := f[4].Value().([]*ua.ExtensionObject)
		for _, eo := range eos {
			switch c := eo.Value.(type) {
			case *ua.ModelChangeStructureDataType:
				if ev.verbs == nil {
					ev.verbs = map[string]ua.ModelChangeStructureVerbMask{}
				}
				ev.verbs[c.Affected.StringID()] = ua.ModelChangeStructureVerbMask(c.Verb)
			case *ua.SemanticChangeStructureDataType:
				ev.sem = append(ev.sem, c.Affected.StringID())
			}
		}
		out = append(out, ev)
	}
	r.item.events = nil
	return out
}

func newViewEvents(t *testing.T, opts ...Option) *viewEvents {
	t.Helper()
	e := &viewEvents{t: t}
	e.s, e.ns = newModelChangeServer(t, opts...)
	e.view = permObject(e.ns, "view", "view", false)
	e.view.SetNodeClass(ua.NodeClassView)
	require.NoError(t, e.view.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(ua.EventNotifierTypeSubscribeToEvents))))
	e.a, e.b = permObject(e.ns, "a", "a", false), permObject(e.ns, "b", "b", false)
	e.ns.AddNodeVersion(e.a)
	e.ns.AddNodeVersion(e.b)
	e.view.AddRef(e.a, id.Organizes, true)
	e.version = e.addVersion(e.view)
	require.Equal(t, uint32(1), e.s.viewVersion(context.Background(), e.view.ID()), "not updated before the server starts")
	e.s.startViews()
	e.atView = recordEvents(e.s, 901, e.view.ID())
	e.atServer = recordEvents(e.s, 902, ua.NewNumericNodeID(0, id.Server))
	return e
}

func (e *viewEvents) addVersion(view *Node) *Node {
	p := permObject(e.ns, view.ID().StringID()+".ViewVersion", "ViewVersion", false)
	p.setAttr(ua.AttributeIDBrowseName, DataValueFromValue(&ua.QualifiedName{Name: "ViewVersion"}))
	p.SetNodeClass(ua.NodeClassVariable)
	require.NoError(e.t, p.SetAttribute(ua.AttributeIDValue, DataValueFromValue(uint32(1))))
	view.AddRef(p, id.HasProperty, true)
	return p
}

// expect checks the ViewVersion and the events in the context of the View, which
// the View and the Server Object have, and returns the last.
func (e *viewEvents) expect(version uint32, verbs ...map[string]ua.ModelChangeStructureVerbMask) {
	e.t.Helper()
	require.Equal(e.t, version, e.s.viewVersion(context.Background(), e.view.ID()))
	got := e.atView.take()
	require.Len(e.t, got, len(verbs))
	var atServer []viewEvent
	for _, ev := range e.atServer.take() {
		if ev.source == e.view.ID().String() {
			atServer = append(atServer, ev)
		}
	}
	require.Equal(e.t, got, atServer, "the Events of the View are those of the Server Object")
	for i, ev := range got {
		require.Equal(e.t, e.view.ID().String(), ev.source)
		require.Equal(e.t, "view", ev.name)
		require.Equal(e.t, verbs[i], ev.verbs)
	}
}

const (
	verbNodeAdded   = ua.ModelChangeStructureVerbMaskNodeAdded
	verbNodeDeleted = ua.ModelChangeStructureVerbMaskNodeDeleted
	verbRefAdded    = ua.ModelChangeStructureVerbMaskReferenceAdded
	verbRefDeleted  = ua.ModelChangeStructureVerbMaskReferenceDeleted
)

type verbs = map[string]ua.ModelChangeStructureVerbMask

// TestViewEvents: the ModelChangeEvents in the context of a View and its
// ViewVersion (Part 3 §5.4, §9.32.3).
func TestViewEvents(t *testing.T) {
	e := newViewEvents(t)

	// A change out of the View.
	out := permObject(e.ns, "out", "out", false)
	e.b.AddRef(out, id.Organizes, true)
	e.expect(1)

	// Nodes enter the View; that without a NodeVersion triggers no event.
	e.a.AddRef(e.b, id.Organizes, true)
	e.expect(2, verbs{"a": verbRefAdded, "b": verbRefAdded | verbNodeAdded})
	require.True(t, e.s.viewTracker.views[e.view.ID().String()].content.hasNode(out.ID()))

	// A change of References between its Nodes.
	e.a.AddRef(e.b, id.HasEventSource, true)
	e.expect(3, verbs{"a": verbRefAdded, "b": verbRefAdded})

	// Only Nodes without a NodeVersion change: the ViewVersion alone.
	plain := permObject(e.ns, "plain", "plain", false)
	out.AddRef(plain, id.Organizes, true)
	e.expect(4)
	plain.AddRef(out, id.GeneratesEvent, true)
	e.expect(4)

	// An update without a verb.
	e.version.AddRef(plain, id.HasDescription, true)
	v := e.ns.AddNewVariableStringNode("v", int32(1))
	e.ns.AddNodeVersion(v)
	e.a.AddRef(v, id.HasComponent, true)
	e.expect(5, verbs{"a": verbRefAdded, "v": verbRefAdded | verbNodeAdded})
	require.NoError(t, v.SetAttribute(ua.AttributeIDValueRank, DataValueFromValue(int32(1))))
	require.Equal(t, uint32(id.BaseModelChangeEventType), e.atView.take()[0].typ)
	require.Len(t, e.atServer.take(), 2, "in the context of the AddressSpace and of the View")
	e.expect(6)

	// A NodeVersion is a Node of the View.
	e.ns.AddNodeVersion(plain)
	e.expect(7)

	// Nodes leave it: "If a Node would only be removed from View "A", but still
	// exists in the AddressSpace".
	e.a.RemoveRef(ua.NewExpandedNodeID(e.b.ID(), "", 0), ua.NewNumericNodeID(0, id.HasEventSource), true)
	e.expect(8, verbs{"a": verbRefDeleted, "b": verbRefDeleted})
	e.a.RemoveRef(ua.NewExpandedNodeID(e.b.ID(), "", 0), ua.NewNumericNodeID(0, id.Organizes), true)
	e.expect(9, verbs{"a": verbRefDeleted, "b": verbRefDeleted | verbNodeDeleted})
	require.Equal(t, ua.StatusGood, e.ns.DeleteNode(v.ID()))
	e.expect(10, verbs{"v": verbNodeDeleted})

	// "The value of the ViewVersion shall always be greater than 0".
	require.NoError(t, e.version.SetAttribute(ua.AttributeIDValue, DataValueFromValue(uint32(math.MaxUint32))))
	e.a.AddRef(e.b, id.Organizes, true)
	e.expect(1, verbs{"a": verbRefAdded, "b": verbRefAdded | verbNodeAdded})

	// A View without Events: the ViewVersion only, also for a Node that is
	// deleted and still the target of a Reference.
	require.NoError(t, e.view.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(0))))
	require.Equal(t, ua.StatusGood, e.ns.DeleteNode(e.b.ID()))
	e.expect(2)
	// An update of Nodes in and out of the View; a ViewVersion without a Value.
	require.NoError(t, e.version.SetAttribute(ua.AttributeIDValue, &ua.DataValue{}))
	require.Zero(t, e.s.viewVersion(context.Background(), e.view.ID()))
	require.NoError(t, e.view.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
	above := permObject(e.ns, "above", "above", false)
	e.ns.AddNodeVersion(above)
	above.AddRef(e.a, id.Organizes, true)
	e.expect(1, verbs{"a": verbRefAdded})
	// The application's ViewVersion stays as it is.
	require.NoError(t, e.view.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
	e.version.SetValueFunc(func() *ua.DataValue { return DataValueFromValue(uint32(40)) })
	e.a.AddRef(out, id.Organizes, true)
	e.expect(40, verbs{"a": verbRefAdded})

	// The View is gone.
	require.Equal(t, ua.StatusGood, e.ns.DeleteNode(e.view.ID()))
	e.atView.take()
	e.a.AddRef(plain, id.Organizes, true)
	require.Empty(t, e.atView.take())
	require.Empty(t, e.s.viewTracker.views)
	e.s.bumpViewVersion(e.view.ID())
	_, after := e.s.lookAtView(e.view.ID())
	require.Nil(t, after)
}

// TestViewEvents_New: a View that is added after the server started, and one
// whose Nodes a NodeSet changes.
func TestViewEvents_New(t *testing.T) {
	e := newViewEvents(t)
	second := NewNode(ua.NewStringNodeID(e.ns.ID(), "second"), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassView)),
		ua.AttributeIDBrowseName: DataValueFromValue(&ua.QualifiedName{Name: "second"}),
	}, nil, nil)
	e.ns.AddNode(second)
	e.addVersion(second)
	v := e.s.viewVersion(context.Background(), second.ID())
	second.AddRef(e.b, id.Organizes, true)
	require.Equal(t, v+1, e.s.viewVersion(context.Background(), second.ID()))
	e.ns.AddNode(second) // again
	require.Equal(t, v+2, e.s.viewVersion(context.Background(), second.ID()), "in place of itself")
	second.AddRef(e.a, id.Organizes, true)
	require.Equal(t, v+3, e.s.viewVersion(context.Background(), second.ID()))
	e.expect(2, verbs{"a": verbRefAdded})

	// References no update reports, as an import has: no Event.
	e.a.addRef(e.b, ua.NewNumericNodeID(0, id.Organizes), true)
	e.s.compareViews()
	e.expect(3)
	require.Equal(t, v+3, e.s.viewVersion(context.Background(), second.ID()), "no new Node")

	// A look that is overtaken by a later one has seen nothing new.
	tracked := e.s.viewTracker.views[e.view.ID().String()]
	tracked.seq = math.MaxUint64
	before, after := e.s.lookAtView(e.view.ID())
	require.Same(t, before, after)
}

// TestViewEvents_Semantic: "SemanticChangeEvents are handled in the context of a
// View the same way as ModelChangeEvents", and "the ViewVersion and NodeVersion
// Properties do not change" (Part 3 §9.33).
func TestViewEvents_Semantic(t *testing.T) {
	e := newViewEvents(t)
	inView := semanticProperty(t, e.ns, e.a, "EURange", int32(1))
	outside := semanticProperty(t, e.ns, e.b, "Other", int32(1))
	version := e.s.viewVersion(context.Background(), e.view.ID())
	e.atView.take()
	e.atServer.take()
	require.NoError(t, outside.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
	e.expect(version)
	require.NoError(t, inView.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
	got, atServer := e.atView.take(), e.atServer.take()
	require.Len(t, got, 1)
	require.Equal(t, uint32(id.SemanticChangeEventType), got[0].typ)
	require.Equal(t, []string{"a"}, got[0].sem)
	require.Len(t, atServer, 2)
	require.Equal(t, "Server", atServer[0].name)
	require.Equal(t, got[0], atServer[1])
	require.Equal(t, version, e.s.viewVersion(context.Background(), e.view.ID()))
}

// TestViewEvents_Notifier: a View "shall provide all Events that occur in any
// Object used as EventNotifier that is part of the content of the View" (Part 3
// §5.4).
func TestViewEvents_Notifier(t *testing.T) {
	for name, opts := range map[string][]Option{"tracked": nil, "off": {WithModelChangeEvents(false)}} {
		t.Run(name, func(t *testing.T) {
			e := newViewEvents(t, opts...)
			require.NoError(t, e.a.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
			e.a.AddRef(e.b, id.HasEventSource, true)
			report := func(n *Node, want int) {
				t.Helper()
				e.atView.take()
				e.s.ReportEvent(&BaseEvent{SourceNode: n.ID(), SourceName: "x", Message: ua.NewLocalizedText("m")})
				got := e.atView.take()
				require.Len(t, got, want)
				if want > 0 {
					require.Equal(t, n.ID().String(), got[0].source)
				}
			}
			emit := func(n *Node, want int) {
				t.Helper()
				e.atView.take()
				at := recordEvents(e.s, 903, n.ID())
				require.NoError(t, e.s.EmitBaseEvent(n.ID(), &BaseEvent{SourceNode: n.ID(), SourceName: "x"}))
				got, here := e.atView.take(), at.take()
				require.Len(t, here, 1)
				require.Len(t, got, want)
				if want > 0 {
					require.Equal(t, here, got, "one event")
				}
				fields := []*ua.Variant{ua.MustVariant([]byte("raw")), ua.MustVariant(ua.NewNumericNodeID(0, id.BaseEventType)),
					ua.MustVariant(n.ID()), ua.MustVariant("raw"), ua.MustVariant(nil)}
				require.NoError(t, e.s.EmitEvent(n.ID(), &ua.EventFieldList{EventFields: fields}))
				require.Len(t, at.take(), 1)
				require.Len(t, e.atView.take(), want)
			}
			report(e.a, 1)
			report(e.b, 1) // a is above it
			emit(e.a, 1)
			emit(e.b, 0) // no notifier, and emitted at b only
			emit(e.view, 1)
			out := permObject(e.ns, "out", "out", false)
			require.NoError(t, out.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
			report(out, 0)
			emit(out, 0)
			require.NoError(t, e.a.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(0))))
			report(e.a, 0)
			emit(e.a, 0)
			require.NoError(t, e.a.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(1))))
			require.NoError(t, e.view.SetAttribute(ua.AttributeIDEventNotifier, DataValueFromValue(byte(0))))
			report(e.a, 0)
		})
	}
}

// With WithModelChangeEvents(false) the application updates the ViewVersion.
func TestViewEvents_Off(t *testing.T) {
	e := newViewEvents(t, WithModelChangeEvents(false))
	e.a.AddRef(e.b, id.Organizes, true)
	e.s.compareViews()
	e.ns.AddNodeVersion(e.view)
	e.expect(1)
}

// Updates of a View at once: each changes its content once.
func TestViewEvents_Concurrent(t *testing.T) {
	e := newViewEvents(t)
	const n = 20
	nodes := make([]*Node, n)
	for i := range nodes {
		nodes[i] = permObject(e.ns, string(rune('A'+i)), "n", false)
	}
	var wg sync.WaitGroup
	for _, o := range nodes {
		wg.Go(func() { e.view.AddRef(o, id.Organizes, true) })
	}
	wg.Wait()
	content := e.s.viewTracker.views[e.view.ID().String()].content
	for _, o := range nodes {
		require.True(t, content.hasNode(o.ID()))
	}
	v := e.s.viewVersion(context.Background(), e.view.ID())
	require.Greater(t, v, uint32(1))
	require.LessOrEqual(t, v, uint32(1+n))
}
