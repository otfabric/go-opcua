// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// hookNS is a NameSpace that answers selected Attribute reads itself, as a
// namespace implemented by an application may do.
type hookNS struct {
	*NodeNameSpace
	attr func(id *ua.NodeID, a ua.AttributeID) (*ua.DataValue, bool)
}

func (h *hookNS) Attribute(id *ua.NodeID, a ua.AttributeID) *ua.DataValue {
	if dv, ok := h.attr(id, a); ok {
		return dv
	}
	return h.NodeNameSpace.Attribute(id, a)
}

// installHookNS adds a namespace whose Attribute reads go through attr first.
func installHookNS(s *Server, attr func(*ua.NodeID, ua.AttributeID) (*ua.DataValue, bool)) *NodeNameSpace {
	ns := NewNodeNameSpace(s, "urn:cov:hook")
	s.mu.Lock()
	s.namespaces[ns.ID()] = &hookNS{NodeNameSpace: ns, attr: attr}
	s.publishNamespaces()
	s.mu.Unlock()
	return ns
}

func newDataTypeNode(nodeID *ua.NodeID, name string) *Node {
	return NewNode(nodeID, map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassDataType)),
		ua.AttributeIDBrowseName: DataValueFromValue(attrs.BrowseName(name)),
	}, nil, nil)
}

func TestPubSubCov_ReadPublished(t *testing.T) {
	s := newTestServer()
	var nilNode *ua.NodeID
	ns := installHookNS(s, func(n *ua.NodeID, _ ua.AttributeID) (*ua.DataValue, bool) {
		if n.StringID() == "vanished" {
			return nil, true
		}
		return nil, false
	})
	arr := ns.AddNewVariableStringNode("arr", []int32{10, 20, 30})
	src := serverDataSource{s}

	out := src.ReadPublishedData(context.Background(), []*ua.PublishedVariableDataType{
		nil,
		{PublishedVariable: nilNode},
		{PublishedVariable: ua.NewStringNodeID(77, "x"), AttributeID: ua.AttributeIDValue}, // unknown namespace
		{PublishedVariable: ua.NewStringNodeID(ns.ID(), "vanished"), AttributeID: ua.AttributeIDValue},
		{PublishedVariable: arr.ID()}, // AttributeID 0 reads the Value
		{PublishedVariable: arr.ID(), AttributeID: ua.AttributeIDValue, IndexRange: "1"},
		{PublishedVariable: arr.ID(), AttributeID: ua.AttributeIDBrowseName, IndexRange: "1"},
		{PublishedVariable: ua.NewStringNodeID(ns.ID(), "missing"), AttributeID: ua.AttributeIDValue, IndexRange: "1"},
		{PublishedVariable: arr.ID(), AttributeID: ua.AttributeIDValue, IndexRange: "7"},
		{PublishedVariable: arr.ID(), IndexRange: "1:1"},
		{PublishedVariable: ua.NewStringNodeID(ns.ID(), "missing"), IndexRange: "x"},
		{PublishedVariable: arr.ID(), AttributeID: ua.AttributeIDArrayDimensions, IndexRange: "0"},
	})
	require.Len(t, out, 12)
	for i := 0; i < 4; i++ {
		require.Equal(t, ua.StatusBadNodeIDUnknown, out[i].Status, "entry %d", i)
	}
	require.Equal(t, ua.StatusOK, out[4].Status)
	require.Equal(t, []int32{10, 20, 30}, out[4].Value.Value())
	require.Equal(t, ua.StatusOK, out[5].Status)
	require.Equal(t, []int32{20}, out[5].Value.Value())
	// "Bad_IndexRangeInvalid is only used for invalid syntax" (Part 4 §7.27).
	require.Equal(t, ua.StatusBadIndexRangeNoData, out[6].Status, "the BrowseName is no array")
	require.Equal(t, ua.StatusBadNodeIDUnknown, out[7].Status, "a value that could not be read keeps its status")
	require.Equal(t, ua.StatusBadIndexRangeNoData, out[8].Status)
	require.Equal(t, ua.StatusBadIndexRangeInvalid, out[9].Status)
	require.Equal(t, ua.StatusBadIndexRangeInvalid, out[10].Status)
	require.Equal(t, []uint32{0}, out[11].Value.Value(), "an Attribute that is an array")
}

func TestPubSubCov_FieldMetaData(t *testing.T) {
	s := newTestServer()
	ns := installHookNS(s, func(n *ua.NodeID, a ua.AttributeID) (*ua.DataValue, bool) {
		if n.StringID() == "expanded" && a == ua.AttributeIDDataType {
			return DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.Double)), true
		}
		return nil, false
	})
	src := serverDataSource{s}

	// Unknown node and non-Value attributes have no field metadata.
	require.Nil(t, src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: ua.NewStringNodeID(ns.ID(), "nope")}))
	scalar := ns.AddNewVariableStringNode("scalar", int32(1))
	require.Nil(t, src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: scalar.ID(), AttributeID: ua.AttributeIDDisplayName}))

	// A DataType given as ExpandedNodeID.
	exp := ns.AddNewVariableStringNode("expanded", 1.5)
	f := src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: exp.ID()})
	require.NotNil(t, f)
	require.Equal(t, "expanded", f.Name)
	require.Equal(t, ua.NewNumericNodeID(0, id.Double), f.DataType)
	require.Equal(t, uint8(ua.TypeIDDouble), f.BuiltInType)

	// No DataType attribute: BaseDataType, encoded as Variant.
	untyped := NewNode(ua.NewStringNodeID(ns.ID(), "untyped"), map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:  DataValueFromValue(uint32(ua.NodeClassVariable)),
		ua.AttributeIDBrowseName: DataValueFromValue(attrs.BrowseName("untyped")),
	}, nil, func() *ua.DataValue { return DataValueFromValue(int32(1)) })
	ns.AddNode(untyped)
	f = src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: untyped.ID(), AttributeID: ua.AttributeIDValue})
	require.NotNil(t, f)
	require.Equal(t, ua.NewNumericNodeID(0, id.BaseDataType), f.DataType)
	require.Equal(t, uint8(ua.TypeIDVariant), f.BuiltInType)
	require.Equal(t, int32(-1), f.ValueRank)

	// An explicit ValueRank attribute wins; a range of an array stays an array.
	matrix := ns.AddNewVariableStringNode("matrix", []int32{1, 2, 3, 4})
	require.NoError(t, matrix.SetAttribute(ua.AttributeIDValueRank, DataValueFromValue(int32(2))))
	f = src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: matrix.ID()})
	require.Equal(t, int32(2), f.ValueRank)
	require.Empty(t, f.ArrayDimensions)
	// The bounds RawData needs: ArrayDimensions, unless any length is
	// allowed, and the MaxStringLength Property.
	require.NoError(t, matrix.SetAttribute(ua.AttributeIDArrayDimensions, DataValueFromValue([]uint32{2, 0})))
	require.Empty(t, src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: matrix.ID()}).ArrayDimensions)
	require.NoError(t, matrix.SetAttribute(ua.AttributeIDArrayDimensions, DataValueFromValue([]uint32{2, 3})))
	maxLen := ns.AddNewVariableNode("MaxStringLength", uint32(12))
	require.NoError(t, maxLen.SetAttribute(ua.AttributeIDBrowseName, DataValueFromValue(attrs.BrowseName("MaxStringLength"))))
	matrix.AddRef(maxLen, id.HasProperty, true)
	f = src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: matrix.ID()})
	require.Equal(t, []uint32{2, 3}, f.ArrayDimensions)
	require.Zero(t, f.MaxStringLength, "of an Int32")
	text := ns.AddNewVariableStringNode("text", "t")
	require.Zero(t, src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: text.ID()}).MaxStringLength)
	text.AddRef(maxLen, id.HasProperty, true)
	require.Equal(t, uint32(12), src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: text.ID()}).MaxStringLength)
	f = src.FieldMetaData(&ua.PublishedVariableDataType{PublishedVariable: matrix.ID(), IndexRange: "0:1"})
	require.Equal(t, int32(1), f.ValueRank)
	require.Empty(t, f.ArrayDimensions)
}

func TestPubSubCov_BuiltinType(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:cov:types")

	// A structure-less custom type derived from Int32.
	derived := newDataTypeNode(ua.NewStringNodeID(ns.ID(), "Derived"), "Derived")
	derived.AddRef(s.Node(ua.NewNumericNodeID(0, id.Int32)), id.HasSubtype, false)
	ns.AddNode(derived)
	require.Equal(t, uint8(ua.TypeIDInt32), s.builtinType(derived.ID()))
	require.True(t, ua.NewNumericNodeID(0, id.Int32).Equal(s.superType(derived.ID())))

	// A type without a supertype and a type that does not exist.
	orphan := newDataTypeNode(ua.NewStringNodeID(ns.ID(), "Orphan"), "Orphan")
	ns.AddNode(orphan)
	require.Nil(t, s.superType(orphan.ID()))
	require.Equal(t, uint8(ua.TypeIDVariant), s.builtinType(orphan.ID()))
	ghost := ua.NewStringNodeID(ns.ID(), "Ghost")
	require.Nil(t, s.superType(ghost))
	require.Equal(t, uint8(ua.TypeIDVariant), s.builtinType(ghost))
	require.Equal(t, uint8(ua.TypeIDVariant), s.builtinType(nil))

	// A cyclic hierarchy must not loop forever.
	a := newDataTypeNode(ua.NewStringNodeID(ns.ID(), "A"), "A")
	b := newDataTypeNode(ua.NewStringNodeID(ns.ID(), "B"), "B")
	a.AddRef(b, id.HasSubtype, false)
	b.AddRef(a, id.HasSubtype, false)
	ns.AddNode(a)
	ns.AddNode(b)
	require.Equal(t, uint8(ua.TypeIDVariant), s.builtinType(a.ID()))
}

func TestPubSubCov_WriteTarget(t *testing.T) {
	s := newTestServer()
	ns := NewNodeNameSpace(s, "urn:cov:targets")
	arr := ns.AddNewVariableStringNode("arr", []int32{0, 0, 0})
	hidden := ns.AddNewVariableStringNode("hidden", []int32{0, 0})
	require.NoError(t, hidden.SetAttribute(ua.AttributeIDAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeNone))))
	require.NoError(t, hidden.SetAttribute(ua.AttributeIDUserAccessLevel, DataValueFromValue(byte(ua.AccessLevelTypeNone))))
	w := serverTargetWriter{s}

	val := DataValueFromValue([]int32{7, 8, 9})
	errs := w.WriteTargets(context.Background(), []pubsub.TargetWrite{
		{Target: &ua.FieldTargetDataType{TargetNodeID: arr.ID()}, Value: val}, // AttributeID 0 writes the Value
	})
	require.Equal(t, []error{nil}, errs)
	require.Equal(t, []int32{7, 8, 9}, arr.Value().Value.Value())

	require.Equal(t, ua.StatusBadNodeIDUnknown, s.writeTarget(nil, val))
	require.Equal(t, ua.StatusBadNodeIDUnknown, s.writeTarget(&ua.FieldTargetDataType{TargetNodeID: arr.ID()}, nil))
	require.Equal(t, ua.StatusBadNodeIDUnknown, s.writeTarget(&ua.FieldTargetDataType{TargetNodeID: ua.NewStringNodeID(88, "x")}, val))

	one := DataValueFromValue([]int32{5})
	// A WriteIndexRange needs the Value attribute and a value to merge.
	require.Equal(t, ua.StatusBadWriteNotSupported, s.writeTarget(&ua.FieldTargetDataType{
		TargetNodeID: arr.ID(), AttributeID: ua.AttributeIDDisplayName, WriteIndexRange: "1"}, one))
	require.Equal(t, ua.StatusBadTypeMismatch, s.writeTarget(&ua.FieldTargetDataType{
		TargetNodeID: arr.ID(), WriteIndexRange: "1"}, &ua.DataValue{}))
	// "Bad_IndexRangeInvalid is only used for invalid syntax" (Part 4 §7.27).
	require.Equal(t, ua.StatusBadIndexRangeInvalid, s.writeTarget(&ua.FieldTargetDataType{
		TargetNodeID: hidden.ID(), WriteIndexRange: "1:1"}, one))
	require.Equal(t, ua.StatusBadIndexRangeNoData, s.writeTarget(&ua.FieldTargetDataType{
		TargetNodeID: arr.ID(), WriteIndexRange: "3"}, one))
	// The current value cannot be read: nothing to merge the range into.
	require.Equal(t, ua.StatusBadIndexRangeNoData, s.writeTarget(&ua.FieldTargetDataType{
		TargetNodeID: hidden.ID(), WriteIndexRange: "1"}, one))
	require.Equal(t, ua.StatusBadNodeIDUnknown, s.writeTarget(&ua.FieldTargetDataType{
		TargetNodeID: ua.NewStringNodeID(ns.ID(), "missing"), WriteIndexRange: "1"}, one))

	require.Equal(t, ua.StatusOK, s.writeTarget(&ua.FieldTargetDataType{TargetNodeID: arr.ID(), WriteIndexRange: "1"}, one))

	// A Variable with WriteFullArrayOnly takes the whole array only.
	full := ns.AddNewVariableStringNode("full", []int32{1, 2, 3})
	require.NoError(t, full.SetAttribute(ua.AttributeIDAccessLevelEx, DataValueFromValue(uint32(ua.AccessLevelExTypeWriteFullArrayOnly))))
	require.Equal(t, ua.StatusBadWriteNotSupported, s.writeTarget(&ua.FieldTargetDataType{TargetNodeID: full.ID(), WriteIndexRange: "1"}, one))
	require.Equal(t, []int32{1, 2, 3}, full.Value().Value.Value(), "nothing written")
	require.Equal(t, ua.StatusOK, s.writeTarget(&ua.FieldTargetDataType{TargetNodeID: full.ID()}, one))
	require.Equal(t, one.Value.Value(), full.Value().Value.Value())
	require.Equal(t, []int32{7, 5, 9}, arr.Value().Value.Value())
}

func TestPubSubCov_EventSource(t *testing.T) {
	s := newTestServer()
	src := serverEventSource{s}
	ctx := context.Background()

	_, err := src.SubscribeEvents(ctx, nil, func([]*ua.Variant) {})
	require.Error(t, err)
	_, err = src.SubscribeEvents(ctx, &ua.PublishedEventsDataType{}, func([]*ua.Variant) {})
	require.Error(t, err)

	notifier := ua.NewNumericNodeID(0, id.Server)
	var got [][]*ua.Variant
	cancel, err := src.SubscribeEvents(ctx, &ua.PublishedEventsDataType{
		EventNotifier:  notifier,
		SelectedFields: []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}}},
	}, func(v []*ua.Variant) { got = append(got, v) })
	require.NoError(t, err)

	ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), Severity: 300}
	s.forwardPubSubEvent(s.modelJournal().position()+1, nil, ev)
	s.forwardPubSubEvent(s.modelJournal().position()+1, notifier, nil)
	s.forwardPubSubEvent(s.modelJournal().position()+1, ua.NewNumericNodeID(0, id.ObjectsFolder), ev) // other notifier
	require.Empty(t, got)

	s.forwardPubSubEvent(s.modelJournal().position()+1, notifier, ev)
	require.Len(t, got, 1)
	require.Equal(t, uint16(300), got[0][0].Value())

	cancel()
	s.forwardPubSubEvent(s.modelJournal().position()+1, notifier, ev)
	require.Len(t, got, 1, "no delivery after unsubscribing")
}

// An event reported as an audit event is published by a PublishedEvents whose
// filter lets the audit EventTypes through, which needs the right to receive
// them, and not by one whose filter is narrowed to other EventTypes.
func TestPubSubEventSourceAuditMark(t *testing.T) {
	s := newTestServer()
	src := serverEventSource{s}
	notifier := ua.NewNumericNodeID(0, id.Server)
	got := map[string]int{}
	for name, typ := range map[string]*ua.NodeID{
		"unfiltered": nil,
		"base":       ua.NewNumericNodeID(0, id.BaseEventType),
		"audit":      ua.NewNumericNodeID(0, id.AuditEventType),
		"system":     ua.NewNumericNodeID(0, id.SystemEventType),
	} {
		ev := &ua.PublishedEventsDataType{
			EventNotifier:  notifier,
			SelectedFields: []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}}},
		}
		if typ != nil {
			ev.Filter = ua.NewEventFilter().Where(ua.OfType(typ)).Build().WhereClause
		}
		cancel, err := src.SubscribeEvents(context.Background(), ev, func([]*ua.Variant) { got[name]++ })
		require.NoError(t, err)
		cleanup.Register(t, cancel)
	}
	forward := func(typ uint32, audit bool) map[string]int {
		clear(got)
		s.forwardPubSubEvent(s.modelJournal().position()+1, notifier, &BaseEvent{EventType: ua.NewNumericNodeID(0, typ), Severity: 100, audit: audit})
		return got
	}
	require.Equal(t, map[string]int{"unfiltered": 1, "base": 1, "system": 1}, forward(id.SystemEventType, false))
	require.Equal(t, map[string]int{"unfiltered": 1, "base": 1}, forward(id.SystemEventType, true), "reported as an audit event")
	require.Equal(t, map[string]int{"unfiltered": 1, "base": 1, "audit": 1}, forward(id.AuditWriteUpdateEventType, true))
}

func TestPubSubCov_StartFailures(t *testing.T) {
	// Without the PublishSubscribe object in namespace 0 the information
	// model cannot be built: Start fails and the server reports Failed.
	s, err := newServerNoNS(EndPoint("localhost", 0), InsecureNoSecurity(),
		EnableAuthMode(ua.UserTokenTypeAnonymous), WithPubSub(nil))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = s.Close() })
	err = s.Start(context.Background())
	require.ErrorContains(t, err, "PublishSubscribe object is missing")
	s.mu.Lock()
	require.Equal(t, ua.ServerStateFailed, s.status.State)
	s.mu.Unlock()

	// A runtime that cannot be created. WithPubSub validates its
	// configuration, so this is a configuration set without it.
	s2, err := newServerNoNS(EndPoint("localhost", 0))
	require.NoError(t, err)
	s2.cfg.pubsub = &pubsubConfig{cfg: &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{{}}}}
	require.Nil(t, s2.PubSub())
	err = s2.startPubSub(context.Background())
	require.ErrorIs(t, err, ua.StatusBadConfigurationError)
	require.ErrorContains(t, err, "server: pubsub")
	s2.closePubSub() // nothing to close
}

// TestPubSubEventSourceMarksAudits: the EventSource of the server is a
// pubsub.AuditEventSource and marks its audit events, so that the queue of
// the DataSetWriter keeps room for them (OBS-R03).
func TestPubSubEventSourceMarksAudits(t *testing.T) {
	s := newTestServer()
	var got []bool
	stop, err := serverEventSource{s}.SubscribeAuditEvents(context.Background(),
		&ua.PublishedEventsDataType{EventNotifier: ua.NewNumericNodeID(0, id.Server)},
		func(_ []*ua.Variant, audit bool) { got = append(got, audit) })
	require.NoError(t, err)
	defer stop()
	sub := func() *pubsubEventSub {
		s.ps.evMu.Lock()
		defer s.ps.evMu.Unlock()
		for sub := range s.ps.evSubs {
			return sub
		}
		return nil
	}()
	require.NotNil(t, sub)
	s.deliverPubSubEvent(sub, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)})
	s.deliverPubSubEvent(sub, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType), audit: true})
	require.Equal(t, []bool{false, true}, got)
}
