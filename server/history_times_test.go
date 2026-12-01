// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
)

// readAllTimes reads the history of n with details, following the continuation
// points, and returns the values of each response.
func readAllTimes(t *testing.T, svc *AttributeService, n *ua.NodeID, details any) (pages [][]*ua.DataValue) {
	t.Helper()
	var cp []byte
	for first := true; first || len(cp) > 0; first = false {
		res := historyRead(t, svc, details, &ua.HistoryReadValueID{NodeID: n, ContinuationPoint: cp})[0]
		require.Equal(t, ua.StatusOK, res.StatusCode)
		pages = append(pages, historyDataValues(res))
		cp = res.ContinuationPoint
	}
	return pages
}

// TestHistoryRead_TimesPages: a read at times has at most maxHistoryTimes
// values, and about maxHistoryTimesBytes bytes of them, in one response, and
// goes on with a continuation point.
func TestHistoryRead_TimesPages(t *testing.T) {
	_, svc, h, v := annotationServer(t)
	times := slices.Repeat([]time.Time{annAt(0), annAt(1)}, maxHistoryTimes/2+5)

	pages := readAllTimes(t, svc, v.ID(), &ua.ReadAtTimeDetails{ReqTimes: times})
	require.Len(t, pages, 2)
	require.Len(t, pages[0], maxHistoryTimes)
	require.Len(t, pages[1], 10)
	for i, dv := range slices.Concat(pages...) {
		require.Equal(t, float64(i%2), dv.Value.Value())
	}
	require.Len(t, readAllTimes(t, svc, v.ID(), &ua.ReadAtTimeDetails{ReqTimes: times[:maxHistoryTimes]}), 1)
	require.Len(t, readAllTimes(t, svc, v.ID(), &ua.ReadAtTimeDetails{}), 1)

	ann := updateAnn(t, svc, v.ID(), ua.PerformUpdateTypeInsert, annValue(1, "a"))
	require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, ann.OperationResults)
	pages = readAllTimes(t, svc, v.ID(), ua.ReadAnnotationDataDetails{ReqTimes: times})
	require.Len(t, pages, 2)
	for i, dv := range slices.Concat(pages...) {
		require.Equal(t, i%2 == 1, annotationOf(dv) != nil)
	}

	// A point of a longer read.
	first := historyRead(t, svc, &ua.ReadAtTimeDetails{ReqTimes: times}, &ua.HistoryReadValueID{NodeID: v.ID()})[0]
	require.NotEmpty(t, first.ContinuationPoint)
	res := historyRead(t, svc, ua.ReadAtTimeDetails{ReqTimes: times[:5]}, &ua.HistoryReadValueID{NodeID: v.ID(), ContinuationPoint: first.ContinuationPoint})[0]
	require.Equal(t, ua.StatusBadContinuationPointInvalid, res.StatusCode)

	// Large values.
	big := strings.Repeat("x", maxHistoryTimesBytes/4)
	h.EnableNode(v.ID(), 10)
	h.RecordValue(v.ID(), &ua.DataValue{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(big), SourceTimestamp: annAt(9)})
	pages = readAllTimes(t, svc, v.ID(), &ua.ReadAtTimeDetails{ReqTimes: slices.Repeat([]time.Time{annAt(9)}, 10)})
	require.Equal(t, []int{4, 4, 2}, []int{len(pages[0]), len(pages[1]), len(pages[2])})
}

// TestFittingValues: values without a value or that do not encode count nothing.
func TestFittingValues(t *testing.T) {
	require.Equal(t, 3, fittingValues([]*ua.DataValue{nil, {}, {Value: ua.MustVariant("x")}}, 1))
	require.Equal(t, 0, fittingValues(nil, 1))
}

// TestReadTimesOfProvider: a provider with another number of values than
// times is not cut.
func TestReadTimesOfProvider(t *testing.T) {
	want := &ua.HistoryReadResult{HistoryData: ua.NewExtensionObject(&ua.HistoryData{DataValues: []*ua.DataValue{{}, {}}})}
	res, next, err := readTimes([]time.Time{annAt(0)}, 0, 1, func([]time.Time) (*ua.HistoryReadResult, error) { return want, nil })
	require.NoError(t, err)
	require.Zero(t, next)
	require.Same(t, want, res)
	res, next, err = readTimes(nil, 0, 1, func([]time.Time) (*ua.HistoryReadResult, error) { return nil, nil })
	require.NoError(t, err)
	require.Zero(t, next)
	require.Nil(t, res)
}

// TestHistoryRead_EventPages: the events of one response have at most
// maxHistoryEventFields fields.
func TestHistoryRead_EventPages(t *testing.T) {
	s, svc, _, n := eventHistoryServer(t)
	const events = maxHistoryEventFields/maxSelectClauses + 3
	h, _ := s.history()
	h.(*Historian).EnableEvents(n.ID(), events)
	for i := range events {
		emitAt(s, n.ID(), "e", i%50, nil)
	}
	clauses := nodeIDClauses(maxSelectClauses)
	var counts []int
	var cp []byte
	for _, max := range []uint32{0, 0} {
		res := historyReadEvents(t, svc, &ua.ReadEventDetails{
			StartTime: evAt(-1), EndTime: evAt(100), NumValuesPerNode: max, Filter: &ua.EventFilter{SelectClauses: clauses},
		}, false, &ua.HistoryReadValueID{NodeID: n.ID(), ContinuationPoint: cp}).Results[0]
		require.Equal(t, ua.StatusOK, res.StatusCode)
		counts = append(counts, len(res.HistoryData.Value.(*ua.HistoryEvent).Events))
		cp = res.ContinuationPoint
	}
	require.Equal(t, []int{events - 3, 3}, counts)
	require.Empty(t, cp)
	res := historyReadEvents(t, svc, &ua.ReadEventDetails{
		StartTime: evAt(-1), EndTime: evAt(100), NumValuesPerNode: 2, Filter: &ua.EventFilter{SelectClauses: clauses[:1]},
	}, false, &ua.HistoryReadValueID{NodeID: n.ID()}).Results[0]
	require.Len(t, res.HistoryData.Value.(*ua.HistoryEvent).Events, 2)
}

// TestEventFieldLists_Ranges: the fields with an IndexRange, which are copies,
// are bounded together; the others are not.
func TestEventFieldLists_Ranges(t *testing.T) {
	s := newTestServer()
	ev := NewHistoricalEvent(&BaseEvent{EventType: n0(id.BaseEventType), Fields: map[string]*ua.Variant{"Text": ua.MustVariant("abcdefgh")}})
	text := func(r string) *ua.SimpleAttributeOperand {
		return &ua.SimpleAttributeOperand{TypeDefinitionID: n0(id.BaseEventType), BrowsePath: []*ua.QualifiedName{{Name: "Text"}}, AttributeID: ua.AttributeIDValue, IndexRange: r}
	}
	lists := s.eventFieldLists([]*HistoricalEvent{ev, ev}, []*ua.SimpleAttributeOperand{text("0:3"), text(""), text("1:2")}, nil, 14, func(e eventView, _ *auditValues) eventView { return e })
	var got [][]any
	for _, l := range lists {
		var fields []any
		for _, f := range l.EventFields {
			fields = append(fields, f.Value())
		}
		got = append(got, fields)
	}
	require.Equal(t, [][]any{{"abcd", "abcdefgh", "bc"}, {ua.StatusBadResponseTooLarge, "abcdefgh", ua.StatusBadResponseTooLarge}}, got)
}

// pagingEvents has a continuation point whatever was found.
type pagingEvents struct {
	*Historian
	released [][]byte
}

func (p *pagingEvents) ReadEvents(n *ua.NodeID, from, to time.Time, most uint32, match func(*HistoricalEvent) bool, cp []byte) ([]*HistoricalEvent, []byte, ua.StatusCode) {
	events, _, st := p.Historian.ReadEvents(n, from, to, most, match, cp)
	return events, []byte("more"), st
}

func (p *pagingEvents) ReleaseContinuation(cp []byte) { p.released = append(p.released, cp) }

// TestHistoryRead_EventFilterSteps: the WhereClause of a HistoryRead takes a
// bounded number of steps for all events, whatever the events beyond them are.
func TestHistoryRead_EventFilterSteps(t *testing.T) {
	s, svc, _, n := eventHistoryServer(t)
	h, _ := s.history()
	text := strings.Repeat("a", maxFilterSteps/8)
	where := &ua.ContentFilter{Elements: []*ua.ContentFilterElement{cfe(ua.FilterOperatorEquals, str(text), str(text))}}
	ev := &filterEvaluator{}
	require.True(t, ev.spendOn(ua.MustVariant(text)))
	events := maxHistoryFilterSteps/ev.steps + 1
	h.(*Historian).EnableEvents(n.ID(), events)
	for i := range events {
		emitAt(s, n.ID(), "e", i%50, nil)
	}
	read := func(w *ua.ContentFilter, most uint32) *ua.HistoryReadResult {
		return historyReadEvents(t, svc, &ua.ReadEventDetails{
			StartTime: evAt(-1), EndTime: evAt(100), NumValuesPerNode: most, Filter: &ua.EventFilter{SelectClauses: nodeIDClauses(1), WhereClause: w},
		}, false, &ua.HistoryReadValueID{NodeID: n.ID()}).Results[0]
	}
	require.Equal(t, ua.StatusOK, read(nil, 0).StatusCode)
	res := read(where, 0)
	require.Equal(t, ua.StatusBadTooManyOperations, res.StatusCode)
	require.Nil(t, res.HistoryData)
	require.Empty(t, res.ContinuationPoint)
	paging := &pagingEvents{Historian: h.(*Historian)}
	s.SetHistorian(paging)
	require.Equal(t, ua.StatusBadTooManyOperations, read(where, 0).StatusCode)
	require.Equal(t, [][]byte{[]byte("more")}, paging.released)
	s.SetHistorian(h)
	res = read(where, 10)
	require.Equal(t, ua.StatusOK, res.StatusCode)
	require.Len(t, res.HistoryData.Value.(*ua.HistoryEvent).Events, 10)
}

// TestDistinctTimes: the order stays, also in another location.
func TestDistinctTimes(t *testing.T) {
	require.Equal(t, []time.Time{annAt(2), annAt(1)}, distinctTimes([]time.Time{annAt(2), annAt(1), annAt(2).In(time.FixedZone("x", 3600)), annAt(1)}))
}

// TestHistorian_DeleteAtTimes: each time is deleted once, with its
// modifications and Annotations.
func TestHistorian_DeleteAtTimes(t *testing.T) {
	_, svc, h, v := annotationServer(t)
	updateAnn(t, svc, v.ID(), ua.PerformUpdateTypeInsert, annValue(20, "a"))
	h.UpdateData(v.ID(), ua.PerformUpdateTypeUpdate, []*ua.DataValue{sample(annAt(1), 9)})
	res := h.DeleteAtTime(v.ID(), []time.Time{annAt(1), annAt(30), annAt(1), annAt(20), annAt(3)})
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNoEntryExists, ua.StatusBadNoEntryExists, ua.StatusOK, ua.StatusOK}, res.OperationResults)
	left, err := h.ReadRaw(v.ID(), annAt(-1), annAt(100), 0, false, nil)
	require.NoError(t, err)
	require.Len(t, historyDataValues(left), 2)
	require.Empty(t, h.annotationsOfLocked(v.ID().String()))
}

// TestNodeShare: the nodes of a request share its limits.
func TestNodeShare(t *testing.T) {
	require.Equal(t, 10, nodeShare(10, 100, 0))
	require.Equal(t, 10, nodeShare(10, 100, 10))
	require.Equal(t, 5, nodeShare(10, 100, 20))
	require.Equal(t, 1, nodeShare(10, 100, 1000))
}

// TestHistoryRead_RequestTimes: the values at times of all nodes of a request
// are bounded.
func TestHistoryRead_RequestTimes(t *testing.T) {
	_, svc, _, v := annotationServer(t)
	times := slices.Repeat([]time.Time{annAt(0)}, maxHistoryTimes)
	nodes := make([]*ua.HistoryReadValueID, 2*maxRequestTimes/maxHistoryTimes)
	for i := range nodes {
		nodes[i] = &ua.HistoryReadValueID{NodeID: v.ID()}
	}
	for _, details := range []any{&ua.ReadAtTimeDetails{ReqTimes: times}, &ua.ReadAnnotationDataDetails{ReqTimes: times}} {
		total := 0
		for _, res := range historyRead(t, svc, details, nodes...) {
			require.Equal(t, ua.StatusOK, res.StatusCode)
			require.NotEmpty(t, res.ContinuationPoint)
			require.NotEmpty(t, historyDataValues(res))
			total += len(historyDataValues(res))
		}
		require.LessOrEqual(t, total, maxRequestTimes)
	}
}

// plainProvider is a HistoryProvider without the optional interfaces.
type plainProvider struct{ HistoryProvider }

// TestHistoryRead_NoAtTimeReader: a provider that reads no values at times.
func TestHistoryRead_NoAtTimeReader(t *testing.T) {
	s, svc, h, v := annotationServer(t)
	s.SetHistorian(plainProvider{h})
	res := historyRead(t, svc, &ua.ReadAtTimeDetails{ReqTimes: []time.Time{annAt(0)}}, &ua.HistoryReadValueID{NodeID: v.ID()})[0]
	require.Equal(t, ua.StatusBadHistoryOperationUnsupported, res.StatusCode)
}

// TestHistoryUpdateEvents_LargeFilter: the limits of an EventFilter hold for
// HistoryUpdate as well.
func TestHistoryUpdateEvents_LargeFilter(t *testing.T) {
	_, svc, _, n := eventHistoryServer(t)
	resp, err := svc.HistoryUpdate(context.Background(), nil, &ua.HistoryUpdateRequest{RequestHeader: reqHeader(),
		HistoryUpdateDetails: []*ua.ExtensionObject{ua.NewExtensionObject(&ua.UpdateEventDetails{
			NodeID: n.ID(), PerformInsertReplace: ua.PerformUpdateTypeInsert, Filter: &ua.EventFilter{SelectClauses: nodeIDClauses(maxSelectClauses + 1)},
		})}}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadEventFilterInvalid, resp.(*ua.HistoryUpdateResponse).Results[0].StatusCode)
}
