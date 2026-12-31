// SPDX-License-Identifier: MIT

package server

import (
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// sharedChildFilter is a filter whose element i is Or(element i+1, element
// i+1), ending in a FALSE comparison: 2^n paths over n elements.
func sharedChildFilter(n int) *ua.ContentFilter {
	el := make([]*ua.ContentFilterElement, n)
	for i := 0; i < n-1; i++ {
		op := ua.NewExtensionObject(&ua.ElementOperand{Index: uint32(i + 1)})
		el[i] = &ua.ContentFilterElement{FilterOperator: ua.FilterOperatorOr, FilterOperands: []*ua.ExtensionObject{op, op}}
	}
	el[n-1] = &ua.ContentFilterElement{FilterOperator: ua.FilterOperatorEquals, FilterOperands: []*ua.ExtensionObject{
		ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(int32(1))}),
		ua.NewExtensionObject(&ua.LiteralOperand{Value: ua.MustVariant(int32(2))}),
	}}
	return &ua.ContentFilter{Elements: el}
}

func TestContentFilterSharedChildLinear(t *testing.T) {
	srv := newTestServer()
	f := sharedChildFilter(64)
	_, ok := validateFilter(f)
	require.True(t, ok)
	node := srv.Node(ua.NewNumericNodeID(0, id.Server))

	done := make(chan struct{})
	var q tvl
	var e bool
	go func() {
		defer close(done)
		q = evalFilter(srv, node, f)
		e = srv.evalEventFilter(&BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}, f, nil)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("filter evaluation is not linear")
	}
	require.Equal(t, tvlFalse, q)
	require.False(t, e)
}

func TestFilterElementLimit(t *testing.T) {
	big := sharedChildFilter(maxFilterElements + 1)
	_, ok := validateFilter(big)
	require.False(t, ok)
	_, ok = validateFilter(sharedChildFilter(maxFilterElements))
	require.True(t, ok)

	srv := newTestServer()
	sel := []*ua.SimpleAttributeOperand{{BrowsePath: []*ua.QualifiedName{{Name: "Severity"}}}}
	_, _, st := srv.validateEventFilter(&ua.EventFilter{SelectClauses: sel, WhereClause: big})
	require.Equal(t, ua.StatusBadEventFilterInvalid, st)
}

// TestFilterOperandLimit: the operands of all elements count.
func TestFilterOperandLimit(t *testing.T) {
	in := func(n int) *ua.ContentFilter {
		ops := make([]*ua.ExtensionObject, n)
		for i := range ops {
			ops[i] = i32(int32(i))
		}
		return &ua.ContentFilter{Elements: []*ua.ContentFilterElement{cfe(ua.FilterOperatorInList, ops...)}}
	}
	_, ok := validateFilter(in(maxFilterOperands))
	require.True(t, ok)
	_, ok = validateFilter(in(maxFilterOperands + 1))
	require.False(t, ok)
	require.False(t, tooLarge(nil))
}

// nodeIDClauses returns n SelectClauses of the NodeId of the event.
func nodeIDClauses(n int) []*ua.SimpleAttributeOperand {
	c := make([]*ua.SimpleAttributeOperand, n)
	for i := range c {
		c[i] = &ua.SimpleAttributeOperand{TypeDefinitionID: ua.NewNumericNodeID(0, id.BaseEventType), AttributeID: ua.AttributeIDNodeID}
	}
	return c
}

// TestSelectClauseLimit: an EventFilter has at most maxSelectClauses
// SelectClauses, of a MonitoredItem and of a HistoryRead, whose WhereClause is
// limited as well.
func TestSelectClauseLimit(t *testing.T) {
	srv := newTestServer()
	_, hdr := newItemTestSub(t, srv, 1)
	read := func(f *ua.EventFilter) ua.StatusCode {
		return checkReadEventDetails(&ua.ReadEventDetails{NumValuesPerNode: 1, EndTime: time.Now(), Filter: f})
	}
	create := func(n int) *ua.MonitoredItemCreateResult {
		req := eventItemRequest(1, true)
		req.RequestedParameters.Filter = ua.NewExtensionObject(&ua.EventFilter{SelectClauses: nodeIDClauses(n)})
		resp, err := srv.MonitoredItemService.CreateMonitoredItems(t.Context(), nil, &ua.CreateMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnBoth,
			ItemsToCreate: []*ua.MonitoredItemCreateRequest{req},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.CreateMonitoredItemsResponse).Results[0]
	}
	require.Equal(t, ua.StatusOK, create(maxSelectClauses).StatusCode)
	require.Equal(t, ua.StatusBadEventFilterInvalid, create(maxSelectClauses+1).StatusCode)
	require.Equal(t, ua.StatusOK, read(&ua.EventFilter{SelectClauses: nodeIDClauses(maxSelectClauses)}))
	require.Equal(t, ua.StatusBadEventFilterInvalid, read(&ua.EventFilter{SelectClauses: nodeIDClauses(maxSelectClauses + 1)}))
	require.Equal(t, ua.StatusBadEventFilterInvalid, read(&ua.EventFilter{
		SelectClauses: nodeIDClauses(1), WhereClause: sharedChildFilter(maxFilterElements + 1),
	}))
}

// TestEventQueueFieldLimit: the queue of an event item has as many events as
// have maxQueuedEventFields fields, also of a ConditionRefresh.
func TestEventQueueFieldLimit(t *testing.T) {
	srv := newTestServer()
	sub, hdr := newItemTestSub(t, srv, 1)
	req := eventItemRequest(maxEventQueueSize, true)
	req.RequestedParameters.Filter = ua.NewExtensionObject(&ua.EventFilter{SelectClauses: nodeIDClauses(maxSelectClauses)})
	resp, err := srv.MonitoredItemService.CreateMonitoredItems(t.Context(), nil, &ua.CreateMonitoredItemsRequest{
		RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToCreate: []*ua.MonitoredItemCreateRequest{req},
	}, 1)
	require.NoError(t, err)
	r := resp.(*ua.CreateMonitoredItemsResponse).Results[0]
	require.Equal(t, ua.StatusOK, r.StatusCode)
	const most = maxQueuedEventFields / maxSelectClauses
	require.EqualValues(t, most, r.RevisedQueueSize)
	require.GreaterOrEqual(t, r.RevisedQueueSize, defaultEventQueueSize)

	item := srv.MonitoredItemService.Items[r.MonitoredItemID]
	modify := func(clauses, size int) *ua.MonitoredItemModifyResult {
		mresp, err := srv.MonitoredItemService.ModifyMonitoredItems(t.Context(), nil, &ua.ModifyMonitoredItemsRequest{
			RequestHeader: hdr, SubscriptionID: 1, TimestampsToReturn: ua.TimestampsToReturnBoth,
			ItemsToModify: []*ua.MonitoredItemModifyRequest{{MonitoredItemID: item.ID, RequestedParameters: &ua.MonitoringParameters{
				QueueSize: uint32(size), Filter: ua.NewExtensionObject(&ua.EventFilter{SelectClauses: nodeIDClauses(clauses)}),
			}}},
		}, 1)
		require.NoError(t, err)
		return mresp.(*ua.ModifyMonitoredItemsResponse).Results[0]
	}
	require.EqualValues(t, maxEventQueueSize, modify(100, 1<<20).RevisedQueueSize)
	require.EqualValues(t, most, modify(maxSelectClauses, 1<<20).RevisedQueueSize)
	require.Equal(t, uint32(1), modify(maxSelectClauses, 1).RevisedQueueSize)

	for range most + 10 {
		srv.deliverToItem(item, srv.refreshEvent(id.RefreshStartEventType, "x"), true, true, &filterBudget{})
	}
	sub.evMu.Lock()
	n := len(item.events)
	sub.evMu.Unlock()
	require.Equal(t, most+1, n, "with the overflow event")

	// The queues of a durable subscription are as large as the application
	// allows.
	sub.durable.Store(true)
	require.EqualValues(t, most, srv.cfg.eventQueueLimit(sub, maxSelectClauses))
	srv.cfg.durable.MaxQueueSize = 5 * maxEventQueueSize
	require.EqualValues(t, 5*most, srv.cfg.eventQueueLimit(sub, maxSelectClauses))
}

// TestFilterStepLimit: the evaluation of a filter takes a bounded number of
// steps; what would need more is NULL.
func TestFilterStepLimit(t *testing.T) {
	srv := newTestServer()
	ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}
	eval := func(t *testing.T, els ...*ua.ContentFilterElement) bool {
		t.Helper()
		f := &ua.ContentFilter{Elements: els}
		_, ok := validateFilter(f)
		require.True(t, ok)
		done := make(chan bool, 1)
		go func() { done <- srv.evalEventFilter(ev, f, nil) }()
		select {
		case got := <-done:
			return got
		case <-time.After(20 * time.Second):
			t.Fatal("filter evaluation is not bounded")
			return false
		}
	}
	long := strings.Repeat("a", 1<<20)
	require.True(t, eval(t, cfe(ua.FilterOperatorLike, str(strings.Repeat("a", 100_000)), str("%a"))))
	require.False(t, eval(t, cfe(ua.FilterOperatorLike, str(long), str(strings.Repeat("%a", 10_000)))))
	require.False(t, eval(t, cfe(ua.FilterOperatorLike, str("a"), str(strings.Repeat("%", maxFilterSteps)))))
	require.False(t, eval(t, cfe(ua.FilterOperatorLike, str("a"), str(strings.Repeat("%", maxFilterSteps/likeTextSteps+1)))))
	require.True(t, eval(t, cfe(ua.FilterOperatorEquals, str(long[:maxFilterSteps/4]), str(long[:maxFilterSteps/4]))))
	require.False(t, eval(t, cfe(ua.FilterOperatorEquals, str(long), str(long))))
	require.False(t, eval(t, cfe(ua.FilterOperatorCast, lit(ua.MustVariant(make([]int32, maxFilterSteps))), lit(ua.MustVariant(ua.NewNumericNodeID(0, id.String))))))

	// Each operator has what the ones before it left over.
	values := lit(ua.MustVariant(make([]int32, 10_000)))
	others := make([]int32, 10_000)
	others[len(others)-1] = 1
	operands := []*ua.ExtensionObject{values}
	for range 100 {
		operands = append(operands, lit(ua.MustVariant(others)))
	}
	require.False(t, eval(t, cfe(ua.FilterOperatorNot, ua.NewExtensionObject(&ua.ElementOperand{Index: 1})), cfe(ua.FilterOperatorInList, operands...)))
	require.True(t, eval(t, cfe(ua.FilterOperatorNot, ua.NewExtensionObject(&ua.ElementOperand{Index: 1})), cfe(ua.FilterOperatorInList, operands[:5]...)))
}

// TestFilterValueSteps: every kind of value counts.
func TestFilterValueSteps(t *testing.T) {
	steps := func(v any) int {
		ev := &filterEvaluator{}
		require.True(t, ev.spendOn(ua.MustVariant(v)))
		return ev.steps
	}
	require.Equal(t, 1, steps(nil))
	require.Equal(t, 1, steps(int32(1)))
	require.Equal(t, 1, steps(time.Now()))
	require.Equal(t, 4, steps("abc"))
	require.Equal(t, 4, steps([]byte{1, 2, 3}))
	require.Equal(t, 5, steps([]string{"a", "b"}))
	require.Equal(t, 1, steps((*ua.NodeID)(nil)))
	require.Equal(t, 5, steps(&ua.QualifiedName{Name: "x"}), "a pointer, a structure, the index and the name")

	ev := &filterEvaluator{steps: maxFilterSteps - 3}
	require.False(t, ev.spendOn(ua.MustVariant([]string{"a", "b"})))
	require.False(t, ev.spend(1))
	require.Equal(t, maxFilterSteps+1, ev.steps)
	_, ok := ev.equal(ua.MustVariant(int32(1)), ua.MustVariant(int32(1)))
	require.False(t, ok)
	_, ordered := ev.order(ua.MustVariant(int32(1)), ua.MustVariant(int32(1)))
	require.Equal(t, tvlNull, ordered)
	type deep struct{ Next any }
	var v any
	for range maxValueDepth {
		v = &deep{Next: v}
	}
	ev = &filterEvaluator{}
	require.False(t, ev.spendOn(ua.MustVariant(ua.NewExtensionObject(v))))
}

// TestEventFilterEmptyArrays: a Cast to an empty or null array of NodeIds is
// NULL.
func TestEventFilterEmptyArrays(t *testing.T) {
	srv := newTestServer()
	for _, typ := range []ua.TypeID{ua.TypeIDNodeID, ua.TypeIDExpandedNodeID} {
		for _, n := range [][]byte{{0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
			v := new(ua.Variant)
			_, err := v.Decode(append([]byte{ua.VariantArrayValues | byte(typ)}, n...))
			require.NoError(t, err)
			for _, el := range []*ua.ContentFilterElement{cfe(ua.FilterOperatorCast, i32(1), lit(v)), cfe(ua.FilterOperatorOfType, lit(v))} {
				f := &ua.EventFilter{SelectClauses: nodeIDClauses(1), WhereClause: &ua.ContentFilter{Elements: []*ua.ContentFilterElement{el}}}
				_, _, st := srv.validateEventFilter(f)
				require.Equal(t, ua.StatusOK, st)
				require.False(t, srv.evalEventFilter(&BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType)}, f.WhereClause, nil))
			}
		}
	}
}

// TestEventDeliveryPanic: a panic in the delivery to one item or
// PublishedEvents is logged; the others have the event.
func TestEventDeliveryPanic(t *testing.T) {
	srv := newTestServer()
	sub, hdr := newItemTestSub(t, srv, 1)
	newEventItem(t, srv, hdr, 1, 2, true)
	newEventItem(t, srv, hdr, 1, 2, true)
	var items atomic.Int32
	srv.cfg.testStop = func(what string, _ *ua.NodeID) {
		if what == "event item" && items.Add(1) == 1 {
			panic("the first item")
		}
	}
	var got int
	for _, deliver := range []func([]*ua.Variant){func([]*ua.Variant) { panic("x") }, func([]*ua.Variant) { got++ }} {
		stop, err := serverEventSource{srv}.SubscribeEvents(t.Context(), &ua.PublishedEventsDataType{EventNotifier: ua.NewNumericNodeID(0, id.Server)}, deliver)
		require.NoError(t, err)
		defer stop()
	}
	emitN(srv, 1, 0)
	require.Equal(t, 1, got)
	evs, _, _ := sub.takeAll()
	require.Len(t, evs, 1)
}

// TestLikePatterns: a literal pattern is compiled once, as long as the patterns
// that are kept are short.
func TestLikePatterns(t *testing.T) {
	like := &likePatterns{}
	compile := func(l *likePatterns, el *ua.ContentFilterElement, pattern string) *regexp.Regexp {
		re, err := l.compile(el, pattern)
		require.NoError(t, err)
		return re
	}
	el := cfe(ua.FilterOperatorLike, str("a"), str("a%"))
	re := compile(like, el, "a%")
	require.Same(t, re, compile(like, el, "a%"))
	require.NotSame(t, re, compile(nil, el, "a%"))
	field := cfe(ua.FilterOperatorLike, str("a"), ua.NewExtensionObject(&ua.SimpleAttributeOperand{}))
	require.NotSame(t, compile(like, field, "b"), compile(like, field, "b"))
	long := cfe(ua.FilterOperatorLike, str("a"), str("x"))
	pattern := strings.Repeat("x", maxLikePatterns)
	require.NotSame(t, compile(like, long, pattern), compile(like, long, pattern))
	_, err := like.compile(long, "[z-a]")
	require.Error(t, err)

	// The items of an EventFilter, and a HistoryRead, keep them.
	srv := newTestServer()
	ev := &BaseEvent{EventType: ua.NewNumericNodeID(0, id.BaseEventType), Message: ua.NewLocalizedText("boiler")}
	kept := &likePatterns{}
	f := &ua.ContentFilter{Elements: []*ua.ContentFilterElement{cfe(ua.FilterOperatorLike, str("boiler"), str("b%"))}}
	require.True(t, srv.evalEventFilter(ev, f, kept))
	require.True(t, srv.evalEventFilter(ev, f, kept))
	require.Len(t, kept.compiled, 1)
}

// TestResolveEventClause_None: there is no clause, or no condition.
func TestResolveEventClause_None(t *testing.T) {
	require.True(t, isNullField(resolveEventClause(&BaseEvent{}, nil)))
	require.True(t, isNullField(resolveEventClause(&BaseEvent{}, nodeIDClauses(1)[0])))
}
