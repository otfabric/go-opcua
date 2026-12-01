// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"math"
	"slices"
	"strconv"
	"testing"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/attrs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// eventTypes is a namespace with EventTypes for the tests of event filters.
type eventTypes struct {
	s  *Server
	ns *NodeNameSpace
	// machine is an EventType with the fields below, sub a subtype without any.
	machine, sub *Node
}

func newEventTypes(t *testing.T) *eventTypes {
	t.Helper()
	s := newTestServer()
	e := &eventTypes{s: s, ns: NewNodeNameSpace(s, "urn:event:types")}
	e.machine = e.node("MachineEventType", ua.NodeClassObjectType, nil)
	s.Node(ua.NewNumericNodeID(0, id.BaseEventType)).AddRef(e.machine, id.HasSubtype, true)
	e.sub = e.node("SubEventType", ua.NodeClassObjectType, nil)
	e.machine.AddRef(e.sub, id.HasSubtype, true)
	e.field(e.machine, "Count", id.Int32, valueRankScalar)
	e.field(e.machine, "Text", id.String, valueRankScalar)
	e.field(e.machine, "Raw", id.ByteString, valueRankScalar)
	e.field(e.machine, "Any", id.BaseDataType, valueRankScalar)
	e.field(e.machine, "Counts", id.Int32, 1)
	e.field(e.machine, "State", id.StatusCode, valueRankScalar)
	part := e.node("Part", ua.NodeClassObject, nil)
	e.machine.AddRef(part, id.HasComponent, true)
	e.field(part, "Serial", id.String, valueRankScalar)
	e.machine.AddRef(e.node("Reset", ua.NodeClassMethod, nil), id.HasComponent, true)
	e.machine.AddRef(e.node("Other", ua.NodeClassVariable, nil), id.HasEventSource, true)
	e.machine.AddRef(e.node("Aside", ua.NodeClassVariable, nil), id.HasTypeDefinition, true)
	part.refs = append(part.refs, nil, &ua.ReferenceDescription{IsForward: true}, &ua.ReferenceDescription{
		IsForward: true, ReferenceTypeID: ua.NewNumericNodeID(0, id.HasProperty),
		BrowseName: e.name("Missing"), NodeID: ua.NewStringExpandedNodeID(e.ns.ID(), "Missing"),
	})
	return e
}

func (e *eventTypes) name(s string) *ua.QualifiedName {
	return &ua.QualifiedName{NamespaceIndex: e.ns.ID(), Name: s}
}

func (e *eventTypes) node(name string, class ua.NodeClass, extra map[ua.AttributeID]*ua.DataValue) *Node {
	a := map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDNodeClass:   DataValueFromValue(uint32(class)),
		ua.AttributeIDBrowseName:  DataValueFromValue(e.name(name)),
		ua.AttributeIDDisplayName: DataValueFromValue(attrs.DisplayName(name, "")),
	}
	for k, v := range extra {
		a[k] = v
	}
	return e.ns.AddNode(NewNode(ua.NewStringNodeID(e.ns.ID(), name), a, nil, nil))
}

func (e *eventTypes) field(parent *Node, name string, typ uint32, rank int32) {
	parent.AddRef(e.node(name, ua.NodeClassVariable, map[ua.AttributeID]*ua.DataValue{
		ua.AttributeIDDataType:  DataValueFromValue(ua.NewNumericExpandedNodeID(0, typ)),
		ua.AttributeIDValueRank: DataValueFromValue(rank),
	}), id.HasProperty, true)
}

// clause selects the Value of a field of the namespace of typ.
func (e *eventTypes) clause(typ *ua.NodeID, names ...string) *ua.SimpleAttributeOperand {
	c := &ua.SimpleAttributeOperand{TypeDefinitionID: typ, AttributeID: ua.AttributeIDValue}
	for _, n := range names {
		c.BrowsePath = append(c.BrowsePath, e.name(n))
	}
	return c
}

func ranged(c *ua.SimpleAttributeOperand, r string) *ua.SimpleAttributeOperand {
	c.IndexRange = r
	return c
}

func attribute(c *ua.SimpleAttributeOperand, a ua.AttributeID) *ua.SimpleAttributeOperand {
	c.AttributeID = a
	return c
}

// TestSelectClauseStatus: the selectClauseResults of Part 4 §7.22.3, Table 145.
func TestSelectClauseStatus(t *testing.T) {
	e := newEventTypes(t)
	base, machine := ua.NewNumericNodeID(0, id.BaseEventType), e.machine.ID()
	foreign := ua.NewStringNodeID(99, "EventTypeOfAnotherServer")
	for name, tc := range map[string]struct {
		c    *ua.SimpleAttributeOperand
		want ua.StatusCode
	}{
		"null":                     {nil, ua.StatusBadTypeDefinitionInvalid},
		"no type":                  {e.clause(nil, "Count"), ua.StatusBadTypeDefinitionInvalid},
		"null type":                {e.clause(ua.NewTwoByteNodeID(0), "Count"), ua.StatusBadTypeDefinitionInvalid},
		"an Object":                {e.clause(ua.NewNumericNodeID(0, id.Server), "Count"), ua.StatusBadTypeDefinitionInvalid},
		"no Node of namespace 0":   {e.clause(ua.NewNumericNodeID(0, 4e9), "Count"), ua.StatusBadTypeDefinitionInvalid},
		"a Variable":               {e.clause(ua.NewStringNodeID(e.ns.ID(), "Count"), "Count"), ua.StatusBadTypeDefinitionInvalid},
		"type of an application":   {e.clause(foreign, "Count"), ua.StatusOK},
		"field":                    {e.clause(machine, "Count"), ua.StatusOK},
		"field of the supertype":   {e.clause(e.sub.ID(), "Count"), ua.StatusOK},
		"field of a component":     {e.clause(machine, "Part", "Serial"), ua.StatusOK},
		"undeclared field":         {e.clause(machine, "Part", "Other"), ua.StatusOK},
		"null name":                {&ua.SimpleAttributeOperand{TypeDefinitionID: base, AttributeID: ua.AttributeIDValue, BrowsePath: []*ua.QualifiedName{nil}}, ua.StatusBadBrowseNameInvalid},
		"empty name":               {e.clause(base, ""), ua.StatusBadBrowseNameInvalid},
		"the event":                {attribute(e.clause(base), ua.AttributeIDNodeID), ua.StatusOK},
		"Value of the event":       {e.clause(base), ua.StatusBadAttributeIDInvalid},
		"NodeId of an Object":      {attribute(e.clause(machine, "Part"), ua.AttributeIDNodeID), ua.StatusOK},
		"Value of an Object":       {e.clause(machine, "Part"), ua.StatusBadAttributeIDInvalid},
		"NodeId of a Variable":     {attribute(e.clause(machine, "Count"), ua.AttributeIDNodeID), ua.StatusBadAttributeIDInvalid},
		"another Attribute":        {attribute(e.clause(machine, "Count"), ua.AttributeIDDisplayName), ua.StatusBadAttributeIDInvalid},
		"range of an array":        {ranged(e.clause(machine, "Counts"), "0:1"), ua.StatusOK},
		"range of a String":        {ranged(e.clause(machine, "Text"), "0:1"), ua.StatusOK},
		"range of a ByteString":    {ranged(e.clause(machine, "Raw"), "0:1"), ua.StatusOK},
		"range of BaseDataType":    {ranged(e.clause(machine, "Any"), "0:1"), ua.StatusOK},
		"range of an unknown":      {ranged(e.clause(machine, "Unknown"), "0:1"), ua.StatusOK},
		"range of a scalar":        {ranged(e.clause(machine, "Count"), "0:1"), ua.StatusBadTypeMismatch},
		"range that is none":       {ranged(e.clause(machine, "Counts"), "2:1"), ua.StatusBadIndexRangeInvalid},
		"a Method is no field":     {e.clause(machine, "Reset"), ua.StatusOK},
		"a Reference to nothing":   {e.clause(machine, "Part", "Missing"), ua.StatusOK},
		"of other ReferenceTypes":  {ranged(e.clause(machine, "Aside"), "0"), ua.StatusOK},
		"without DataType or rank": {ranged(e.clause(machine, "Other"), "0"), ua.StatusOK},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, tc.want, e.s.selectClauseStatus(tc.c)) })
	}
	require.False(t, hasScalarRank(e.node("Bare", ua.NodeClassVariable, nil)))
	require.Nil(t, (*Server)(nil).eventDeclaration(base, []*ua.QualifiedName{e.name("Count")}))
	require.Nil(t, e.s.eventDeclaration(nil, []*ua.QualifiedName{e.name("Count")}))
	require.Nil(t, e.s.eventDeclaration(machine, []*ua.QualifiedName{nil}))

	// Two types that are each other's subtypes.
	a, b := e.node("A", ua.NodeClassObjectType, nil), e.node("B", ua.NodeClassObjectType, nil)
	a.AddRef(b, id.HasSubtype, true)
	b.AddRef(a, id.HasSubtype, true)
	require.Nil(t, e.s.eventDeclaration(a.ID(), []*ua.QualifiedName{e.name("Count")}))
	require.False(t, e.s.eventTypeMatches(a.ID(), machine))
	// A type without a Reference to its supertype: that of the supertype counts.
	c := e.node("C", ua.NodeClassObjectType, nil)
	e.machine.AddRef(c, id.HasSubtype, true)
	c.refs = nil
	require.True(t, e.s.eventTypeMatches(c.ID(), machine))
	require.False(t, e.s.eventTypeMatches(c.ID(), e.sub.ID()))
	require.True(t, e.s.eventTypeMatches(e.sub.ID(), machine))
	require.False(t, e.s.eventTypeMatches(machine, e.sub.ID()))
}

// TestValidateEventFilterClauses: "At least one valid clause shall be specified"
// (Part 4 §7.22.3); the field of one with an error is null.
func TestValidateEventFilterClauses(t *testing.T) {
	e := newEventTypes(t)
	good, bad := e.clause(e.machine.ID(), "Count"), e.clause(nil, "Count")

	emi, res, st := e.s.validateEventFilter(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{bad, good}})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeDefinitionInvalid, ua.StatusOK}, res.SelectClauseResults)
	fields := e.s.selectEventFields(&BaseEvent{EventType: e.machine.ID(), Fields: map[string]*ua.Variant{"Count": ua.MustVariant(int32(3))}}, emi.SelectClauses)
	require.Nil(t, fields[0].Value())
	require.Equal(t, int32(3), fields[1].Value())

	emi, res, st = e.s.validateEventFilter(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{bad}})
	require.Equal(t, ua.StatusBadEventFilterInvalid, st)
	require.Nil(t, emi)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTypeDefinitionInvalid}, res.SelectClauseResults)

	_, res, st = e.s.validateEventFilter(&ua.EventFilter{
		SelectClauses: []*ua.SimpleAttributeOperand{good},
		WhereClause:   &ua.ContentFilter{Elements: make([]*ua.ContentFilterElement, maxFilterElements+1)},
	})
	require.Equal(t, ua.StatusBadEventFilterInvalid, st)
	require.Nil(t, res)
}

// TestValidateWhere: the elementResults of a WhereClause (Part 4 Tables 117, 143).
func TestValidateWhere(t *testing.T) {
	e := newEventTypes(t)
	sao := func(c *ua.SimpleAttributeOperand) *ua.ExtensionObject { return ua.NewExtensionObject(c) }
	for name, tc := range map[string]struct {
		el            *ua.ContentFilterElement
		status        ua.StatusCode
		operandStatus []ua.StatusCode
	}{
		"field": {cfe(ua.FilterOperatorEquals, sao(e.clause(e.machine.ID(), "Count")), i32(1)),
			ua.StatusOK, []ua.StatusCode{ua.StatusOK, ua.StatusOK}},
		"no type": {cfe(ua.FilterOperatorIsNull, sao(e.clause(nil, "Count"))),
			ua.StatusOK, []ua.StatusCode{ua.StatusOK}},
		"no EventType": {cfe(ua.FilterOperatorIsNull, sao(e.clause(ua.NewNumericNodeID(0, id.Server), "Count"))),
			ua.StatusBadFilterOperandInvalid, []ua.StatusCode{ua.StatusBadNotTypeDefinition}},
		"range": {cfe(ua.FilterOperatorEquals, sao(ranged(e.clause(e.machine.ID(), "Counts"), "x")), i32(1)),
			ua.StatusBadFilterOperandInvalid, []ua.StatusCode{ua.StatusBadIndexRangeInvalid, ua.StatusOK}},
		"AttributeOperand": {cfe(ua.FilterOperatorIsNull, attrOp(ua.NewNumericNodeID(0, id.Server), ua.AttributeIDValue)),
			ua.StatusBadFilterOperandInvalid, []ua.StatusCode{ua.StatusBadFilterOperandInvalid}},
		"OfType of a field": {cfe(ua.FilterOperatorOfType, sao(e.clause(e.machine.ID(), "Count"))),
			ua.StatusOK, []ua.StatusCode{ua.StatusOK}},
		"InView": {cfe(ua.FilterOperatorInView, lit(ua.MustVariant(ua.NewNumericNodeID(0, id.ViewsFolder)))),
			ua.StatusBadFilterOperatorUnsupported, []ua.StatusCode{ua.StatusOK}},
		"RelatedTo": {cfe(ua.FilterOperatorRelatedTo, i32(1), i32(1), i32(1), i32(1)),
			ua.StatusBadFilterOperatorUnsupported, nil},
	} {
		t.Run(name, func(t *testing.T) {
			res, _ := e.s.validateWhere(&ua.ContentFilter{Elements: []*ua.ContentFilterElement{tc.el}})
			require.Equal(t, tc.status, res.ElementResults[0].StatusCode)
			if tc.operandStatus != nil {
				if !slices.ContainsFunc(tc.operandStatus, func(st ua.StatusCode) bool { return st != ua.StatusOK }) {
					tc.operandStatus = []ua.StatusCode{} // "empty if no operand errors occurred"
				}
				require.Equal(t, tc.operandStatus, res.ElementResults[0].OperandStatusCodes)
			}
		})
	}
}

// TestSelectField: the fields of an event (Part 4 §7.22.3, §7.7.4.5).
func TestSelectField(t *testing.T) {
	e := newEventTypes(t)
	machine := e.machine.ID()
	ev := &BaseEvent{EventType: e.sub.ID(), Fields: map[string]*ua.Variant{
		"Count":  ua.MustVariant(int32(3)),
		"Text":   ua.MustVariant("añb"),
		"Raw":    ua.MustVariant([]byte{1, 2, 3}),
		"Counts": ua.MustVariant([]int32{1, 2, 3}),
		"State":  ua.MustVariant(ua.StatusBad),
		"Any":    ua.MustVariant(ua.StatusBadNotReadable),
	}}
	maxEnd := "1:" + strconv.Itoa(math.MaxInt)
	for name, tc := range map[string]struct {
		c    *ua.SimpleAttributeOperand
		want any
	}{
		"null":                   {nil, nil},
		"field":                  {e.clause(machine, "Count"), int32(3)},
		"of the type":            {e.clause(e.sub.ID(), "Count"), int32(3)},
		"of another type":        {e.clause(ua.NewNumericNodeID(0, id.SystemEventType), "Count"), nil},
		"of BaseEventType":       {e.clause(ua.NewNumericNodeID(0, id.BaseEventType), "Count"), int32(3)},
		"of no type":             {e.clause(nil, "Count"), int32(3)},
		"of no AttributeId":      {attribute(e.clause(nil, "Count"), 0), int32(3)},
		"another Attribute":      {attribute(e.clause(nil, "Count"), ua.AttributeIDDisplayName), nil},
		"NodeId of a field":      {attribute(e.clause(nil, "Count"), ua.AttributeIDNodeID), nil},
		"no condition":           {attribute(e.clause(nil), ua.AttributeIDNodeID), nil},
		"range":                  {ranged(e.clause(machine, "Counts"), "1:2"), []int32{2, 3}},
		"range of nothing":       {ranged(e.clause(machine, "Counts"), "3"), ua.StatusBadIndexRangeNoData},
		"range of a scalar":      {ranged(e.clause(machine, "Count"), "1"), int32(3)},
		"range of a null":        {ranged(e.clause(machine, "Gone"), "1"), nil},
		"range of a text":        {ranged(e.clause(machine, "Text"), "1:2"), "ñb"},
		"element of a text":      {ranged(e.clause(machine, "Text"), "0"), "a"},
		"end of a text":          {ranged(e.clause(machine, "Text"), maxEnd), "ñb"},
		"beyond a text":          {ranged(e.clause(machine, "Text"), "3"), ua.StatusBadIndexRangeNoData},
		"two ranges of a text":   {ranged(e.clause(machine, "Text"), "0,1"), ua.StatusBadIndexRangeNoData},
		"range of a ByteString":  {ranged(e.clause(machine, "Raw"), "1:2"), []byte{2, 3}},
		"two ranges of an array": {ranged(e.clause(machine, "Counts"), "0,1"), ua.StatusBadIndexRangeNoData},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, tc.want, e.s.selectField(ev, tc.c).Value()) })
	}

	// "The Server shall use a null value if any error occurs" in a WhereClause.
	where := func(el ...*ua.ContentFilterElement) bool {
		return e.s.evalEventFilter(ev, &ua.ContentFilter{Elements: el}, nil)
	}
	field := func(c *ua.SimpleAttributeOperand) *ua.ExtensionObject { return ua.NewExtensionObject(c) }
	require.True(t, where(cfe(ua.FilterOperatorIsNull, field(ranged(e.clause(machine, "Counts"), "3")))))
	require.True(t, where(cfe(ua.FilterOperatorEquals, field(ranged(e.clause(machine, "Counts"), "1")), i32(2))))
	// IsNull: "TRUE if operand[0] is a null value", and for a StatusCode in
	// place of the value of a field (Part 4 Table 118).
	require.False(t, where(cfe(ua.FilterOperatorIsNull, field(e.clause(machine, "Count")))))
	require.False(t, where(cfe(ua.FilterOperatorIsNull, field(e.clause(machine, "State")))))
	require.False(t, where(cfe(ua.FilterOperatorIsNull, field(e.clause(machine, "Any")))))
	require.False(t, where(cfe(ua.FilterOperatorIsNull, lit(ua.MustVariant(ua.StatusBad)))))
	ev.Fields["Count"] = ua.MustVariant(ua.StatusBadNotReadable)
	require.True(t, where(cfe(ua.FilterOperatorIsNull, field(e.clause(machine, "Count")))))
	// A filter whose root is NULL passes no event.
	require.False(t, where(cfe(ua.FilterOperatorGreaterThan, field(e.clause(machine, "Gone")), i32(1))))
	require.False(t, where(cfe(ua.FilterOperatorNot, elemOp(1)), cfe(ua.FilterOperatorGreaterThan, field(e.clause(machine, "Gone")), i32(1))))
}

// TestEventFilterRefused: the FilterResult of a refused EventFilter of
// CreateMonitoredItems and ModifyMonitoredItems has the errors of its clauses
// (Part 4 §5.13.2.2, §5.13.3.2).
func TestEventFilterRefused(t *testing.T) {
	e := newEventTypes(t)
	for name, filter := range map[string]*ua.ExtensionObject{
		"no clause":          ua.NewExtensionObject(&ua.EventFilter{}),
		"a DataChangeFilter": ua.NewExtensionObject(&ua.DataChangeFilter{}),
		"none":               nil,
		"another":            ua.NewExtensionObject(&ua.Argument{}),
	} {
		_, res, st := e.s.MonitoredItemService.parseEventFilter(filter)
		require.NotEqual(t, ua.StatusOK, st, name)
		require.NotNil(t, res, name)
		require.Nil(t, res.Value, name)
	}

	_, hdr := newItemTestSub(t, e.s, 1)
	item := newEventItem(t, e.s, hdr, 1, 10, true)
	bad := eventItemRequest(10, true)
	bad.RequestedParameters.Filter = ua.NewExtensionObject(&ua.EventFilter{SelectClauses: []*ua.SimpleAttributeOperand{e.clause(nil, "Count")}})
	refused := func(st ua.StatusCode, res *ua.ExtensionObject) {
		t.Helper()
		require.Equal(t, ua.StatusBadEventFilterInvalid, st)
		require.Equal(t, []ua.StatusCode{ua.StatusBadTypeDefinitionInvalid}, res.Value.(*ua.EventFilterResult).SelectClauseResults)
	}
	resp, err := e.s.MonitoredItemService.CreateMonitoredItems(context.Background(), nil, &ua.CreateMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToCreate: []*ua.MonitoredItemCreateRequest{bad},
	}, 1)
	require.NoError(t, err)
	created := resp.(*ua.CreateMonitoredItemsResponse).Results[0]
	refused(created.StatusCode, created.FilterResult)
	before := e.s.eventItems.get(item.ID)
	resp, err = e.s.MonitoredItemService.ModifyMonitoredItems(context.Background(), nil, &ua.ModifyMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: item.ID, RequestedParameters: bad.RequestedParameters}},
	}, 1)
	require.NoError(t, err)
	modified := resp.(*ua.ModifyMonitoredItemsResponse).Results[0]
	refused(modified.StatusCode, modified.FilterResult)
	require.Same(t, before, e.s.eventItems.get(item.ID), "the filter of the item stays")
}
