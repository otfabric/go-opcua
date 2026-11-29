// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server/aggregate"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// table1Time is the time "h:mm" of Part 11 §4.6 Table 1.
func table1Time(t *testing.T, s string) time.Time {
	t.Helper()
	if s == "" {
		return time.Time{}
	}
	h, m, ok := strings.Cut(s, ":")
	require.True(t, ok, s)
	hh, err := strconv.Atoi(h)
	require.NoError(t, err)
	mm, err := strconv.Atoi(m)
	require.NoError(t, err)
	return time.Date(2026, 1, 1, hh, mm, 0, 0, time.UTC)
}

// table1 is the node of Part 11 §4.6 Table 1: "a Historian that has values
// stored at 5:00, 5:02, 5:03, 5:05 and 5:06".
func table1(t *testing.T) (*Historian, *ua.NodeID) {
	t.Helper()
	h := NewHistorian()
	n := ua.NewStringNodeID(2, "table1")
	h.EnableNode(n, 100)
	for _, at := range []string{"5:00", "5:02", "5:03", "5:05", "5:06"} {
		h.RecordValue(n, &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp,
			Value:        ua.MustVariant(at), SourceTimestamp: table1Time(t, at),
		})
	}
	return h, n
}

// table1Values writes the values of a result as Table 1 does.
func table1Values(t *testing.T, res *ua.HistoryReadResult, reverse bool) []string {
	t.Helper()
	var out []string
	for i, dv := range res.HistoryData.Value.(*ua.HistoryData).DataValues {
		if dv.Status == ua.StatusBadBoundNotFound {
			require.Nil(t, dv.Value)
			bound := "FIRST"
			if (i > 0) != reverse {
				bound = "LAST"
			}
			out = append(out, bound+dv.SourceTimestamp.Format("@3:04:05"))
			continue
		}
		require.Equal(t, dv.SourceTimestamp.Format("3:04"), dv.Value.Value())
		out = append(out, dv.Value.Value().(string))
	}
	return out
}

// TestHistorian_ReadRaw_Table1 reads the examples of Part 11 §4.6 Table 1.
func TestHistorian_ReadRaw_Table1(t *testing.T) {
	for _, tc := range []struct {
		start, end string
		num        uint32
		bounds     bool
		want       string
	}{
		{"5:00", "5:05", 0, true, "5:00, 5:02, 5:03, 5:05"},
		{"5:00", "5:05", 0, false, "5:00, 5:02, 5:03"},
		{"5:01", "5:04", 0, true, "5:00, 5:02, 5:03, 5:05"},
		{"5:01", "5:04", 0, false, "5:02, 5:03"},
		{"5:05", "5:00", 0, true, "5:05, 5:03, 5:02, 5:00"},
		{"5:05", "5:00", 0, false, "5:05, 5:03, 5:02"},
		{"5:04", "5:01", 0, true, "5:05, 5:03, 5:02, 5:00"},
		{"5:04", "5:01", 0, false, "5:03, 5:02"},
		{"4:59", "5:05", 0, true, "FIRST@4:59:00, 5:00, 5:02, 5:03, 5:05"},
		{"4:59", "5:05", 0, false, "5:00, 5:02, 5:03"},
		{"5:01", "5:07", 0, true, "5:00, 5:02, 5:03, 5:05, 5:06, LAST@5:07:00"},
		{"5:01", "5:07", 0, false, "5:02, 5:03, 5:05, 5:06"},
		{"5:00", "5:05", 3, true, "5:00, 5:02, 5:03"},
		{"5:00", "5:05", 3, false, "5:00, 5:02, 5:03"},
		{"5:01", "5:04", 3, true, "5:00, 5:02, 5:03"},
		{"5:01", "5:04", 3, false, "5:02, 5:03"},
		{"5:05", "5:00", 3, true, "5:05, 5:03, 5:02"},
		{"5:05", "5:00", 3, false, "5:05, 5:03, 5:02"},
		{"5:04", "5:01", 3, true, "5:05, 5:03, 5:02"},
		{"5:04", "5:01", 3, false, "5:03, 5:02"},
		{"4:59", "5:05", 3, true, "FIRST@4:59:00, 5:00, 5:02"},
		{"4:59", "5:05", 3, false, "5:00, 5:02, 5:03"},
		{"5:01", "5:07", 3, true, "5:00, 5:02, 5:03"},
		{"5:01", "5:07", 3, false, "5:02, 5:03, 5:05"},
		{"5:00", "", 3, true, "5:00, 5:02, 5:03"},
		{"5:00", "", 3, false, "5:00, 5:02, 5:03"},
		{"5:00", "", 6, true, "5:00, 5:02, 5:03, 5:05, 5:06, LAST@5:06:01"},
		{"5:00", "", 6, false, "5:00, 5:02, 5:03, 5:05, 5:06"},
		{"5:07", "", 6, true, "5:06, LAST@5:06:01"},
		{"5:07", "", 6, false, ""},
		{"", "5:06", 3, true, "5:06, 5:05, 5:03"},
		{"", "5:06", 3, false, "5:06, 5:05, 5:03"},
		{"", "5:06", 6, true, "5:06, 5:05, 5:03, 5:02, 5:00, FIRST@4:59:59"},
		{"", "5:06", 6, false, "5:06, 5:05, 5:03, 5:02, 5:00"},
		{"", "4:48", 6, true, "5:00, FIRST@4:59:59"},
		{"", "4:48", 6, false, ""},
		{"4:48", "4:48", 0, true, "FIRST@4:48:00, 5:00"},
		{"4:48", "4:48", 0, false, ""},
		{"4:48", "4:48", 1, true, "FIRST@4:48:00"},
		{"4:48", "4:48", 1, false, ""},
		{"4:48", "4:48", 2, true, "FIRST@4:48:00, 5:00"},
		{"5:00", "5:00", 0, true, "5:00, 5:02"},
		{"5:00", "5:00", 0, false, "5:00"},
		{"5:00", "5:00", 1, true, "5:00"},
		{"5:00", "5:00", 1, false, "5:00"},
		{"5:01", "5:01", 0, true, "5:00, 5:02"},
		{"5:01", "5:01", 0, false, ""},
		{"5:01", "5:01", 1, true, "5:00"},
		{"5:01", "5:01", 1, false, ""},
	} {
		t.Run(fmt.Sprintf("%s to %s, %d, %t", tc.start, tc.end, tc.num, tc.bounds), func(t *testing.T) {
			h, n := table1(t)
			start, end := table1Time(t, tc.start), table1Time(t, tc.end)
			reverse := start.After(end) && !end.IsZero() || start.IsZero()
			res, err := h.ReadRaw(n, start, end, tc.num, tc.bounds, nil)
			require.NoError(t, err)
			require.Equal(t, tc.want, strings.Join(table1Values(t, res, reverse), ", "))
			want := ua.StatusOK
			if tc.want == "" {
				want = ua.StatusGoodNoData // "NODATA"
			}
			require.Equal(t, want, res.StatusCode)

			// In pages of one value: the same values in the same order.
			if tc.num != 0 {
				return
			}
			var pages []string
			var cp []byte
			for first := true; first || len(cp) > 0; first = false {
				res, err := h.ReadRaw(n, start, end, 1, tc.bounds, cp)
				require.NoError(t, err)
				for _, dv := range res.HistoryData.Value.(*ua.HistoryData).DataValues {
					pages = append(pages, dv.SourceTimestamp.Format("3:04"))
				}
				cp = res.ContinuationPoint
			}
			var all []string
			for _, dv := range res.HistoryData.Value.(*ua.HistoryData).DataValues {
				all = append(all, dv.SourceTimestamp.Format("3:04"))
			}
			require.Equal(t, all, pages)
			require.Empty(t, h.continuations)
		})
	}
}

// TestHistorian_ReadRaw_Continuation: a continuation point goes on after the
// last value returned, whatever is stored or dropped meanwhile, and is one
// of its node and read.
func TestHistorian_ReadRaw_Continuation(t *testing.T) {
	h := NewHistorian()
	n, other := ua.NewStringNodeID(2, "cp"), ua.NewStringNodeID(2, "other")
	h.EnableNode(n, 4)
	h.EnableNode(other, 4)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	histFill(h, n, base, 4)

	res, err := h.ReadRaw(n, base, base.Add(time.Hour), 2, false, nil)
	require.NoError(t, err)
	require.Equal(t, []float64{0, 1}, histValues(t, res))
	cp := res.ContinuationPoint
	require.NotEmpty(t, cp)
	for _, read := range []func() (*ua.HistoryReadResult, error){
		func() (*ua.HistoryReadResult, error) { return h.ReadRaw(other, base, time.Time{}, 2, false, cp) },
		func() (*ua.HistoryReadResult, error) { return h.ReadRawAnnotations(n, base, time.Time{}, 2, cp) },
		func() (*ua.HistoryReadResult, error) { return h.ReadModified(n, base, time.Time{}, 2, cp) },
	} {
		res, err := read()
		require.NoError(t, err)
		require.Equal(t, ua.StatusBadContinuationPointInvalid, res.StatusCode)
	}
	// Two samples more: the two oldest are dropped.
	for i := 4; i < 6; i++ {
		h.RecordValue(n, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(float64(i)), SourceTimestamp: base.Add(time.Duration(i) * time.Second)})
	}
	res, err = h.ReadRaw(n, time.Time{}, time.Time{}, 0, false, cp)
	require.NoError(t, err)
	require.Equal(t, []float64{2, 3}, histValues(t, res))
	res, err = h.ReadRaw(n, time.Time{}, time.Time{}, 0, false, res.ContinuationPoint)
	require.NoError(t, err)
	require.Equal(t, []float64{4, 5}, histValues(t, res))
	require.Empty(t, res.ContinuationPoint, "the values up to the limit are all")
}

// TestHistorian_ReadRaw_SameTimestamp: "the Server shall return the most
// recent value" of a timestamp, with the Extra Data bit (Part 11 §6.5.3.2).
func TestHistorian_ReadRaw_SameTimestamp(t *testing.T) {
	h := NewHistorian()
	n := ua.NewStringNodeID(2, "same")
	h.EnableNode(n, 10)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, at := range []int{1, 0, 1, 1, 2} {
		h.RecordValue(n, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(float64(i)), SourceTimestamp: base.Add(time.Duration(at) * time.Second)})
	}
	res, err := h.ReadRaw(n, base, base.Add(time.Hour), 0, false, nil)
	require.NoError(t, err)
	require.Equal(t, []float64{1, 3, 4}, histValues(t, res))
	dvs := res.HistoryData.Value.(*ua.HistoryData).DataValues
	require.Zero(t, dvs[0].Status)
	require.Equal(t, ua.StatusCodeHistorianExtraData|ua.StatusCodeInfoTypeDataValue, dvs[1].Status)
	require.NotZero(t, dvs[1].EncodingMask&ua.DataValueStatusCode)
	require.Zero(t, dvs[2].Status)
	res, err = h.ReadRaw(n, time.Time{}, base.Add(time.Second), 10, false, nil)
	require.NoError(t, err)
	require.Equal(t, []float64{3, 1}, histValues(t, res))
}

// TestHistorian_ReadModified_Pages: at most numValuesPerNode modifications
// "are returned along with a ContinuationPoint", those of a timestamp "from
// the most recent to oldest modification timestamp" (Part 11 §6.5.3.3).
func TestHistorian_ReadModified_Pages(t *testing.T) {
	h := NewHistorian()
	n := ua.NewStringNodeID(2, "mod")
	h.EnableNode(n, 10)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	value := func(sec int, v float64) []*ua.DataValue {
		return []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(v), SourceTimestamp: base.Add(time.Duration(sec) * time.Second)}}
	}
	for _, u := range []struct {
		perform ua.PerformUpdateType
		sec     int
		v       float64
		want    ua.StatusCode
	}{
		{ua.PerformUpdateTypeInsert, 1, 10, ua.StatusOK}, {ua.PerformUpdateTypeReplace, 1, 11, ua.StatusOK},
		{ua.PerformUpdateTypeUpdate, 1, 12, ua.StatusGoodEntryReplaced},
		{ua.PerformUpdateTypeInsert, 0, 1, ua.StatusOK}, {ua.PerformUpdateTypeUpdate, 2, 20, ua.StatusGoodEntryInserted},
	} {
		require.Equal(t, []ua.StatusCode{u.want}, h.UpdateData(n, u.perform, value(u.sec, u.v)).OperationResults)
	}
	read := func(start, end time.Time, num uint32) (vals []float64, types []ua.HistoryUpdateType, pages int) {
		t.Helper()
		var cp []byte
		for first := true; first || len(cp) > 0; first = false {
			res, err := h.ReadModified(n, start, end, num, cp)
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.StatusCode)
			d := res.HistoryData.Value.(*ua.HistoryModifiedData)
			require.Len(t, d.ModificationInfos, len(d.DataValues))
			for i, dv := range d.DataValues {
				vals = append(vals, dv.Value.Value().(float64))
				types = append(types, d.ModificationInfos[i].UpdateType)
				require.False(t, d.ModificationInfos[i].ModificationTime.IsZero())
			}
			if num > 0 {
				require.LessOrEqual(t, len(d.DataValues), int(num))
			}
			cp = res.ContinuationPoint
			pages++
		}
		return vals, types, pages
	}
	// The value of an INSERT is the new one, that of the others the old one.
	wantValues := []float64{1, 11, 10, 10, 20}
	wantTypes := []ua.HistoryUpdateType{ua.HistoryUpdateTypeInsert, ua.HistoryUpdateTypeReplace, ua.HistoryUpdateTypeReplace, ua.HistoryUpdateTypeInsert, ua.HistoryUpdateTypeInsert}
	for num, wantPages := range map[uint32]int{0: 1, 1: 5, 2: 3, 5: 1, 9: 1} {
		vals, types, pages := read(base, base.Add(time.Hour), num)
		require.Equal(t, wantValues, vals, num)
		require.Equal(t, wantTypes, types)
		require.Equal(t, wantPages, pages)
		vals, _, _ = read(base.Add(time.Hour), base.Add(-time.Second), num)
		require.Equal(t, []float64{20, 10, 10, 11, 1}, vals, "reverse order")
	}
	vals, _, _ := read(base, base.Add(time.Second), 0)
	require.Equal(t, []float64{1}, vals, "without the end of the time domain")
	vals, _, _ = read(time.Time{}, base, 5)
	require.Equal(t, []float64{1}, vals)
	require.Empty(t, h.continuations)

	res, err := h.ReadModified(n, base.Add(time.Hour), base.Add(2*time.Hour), 0, nil)
	require.NoError(t, err)
	require.Equal(t, ua.StatusGoodNoData, res.StatusCode)
}

// TestHistorian_ReadAtTime: a sample at the time, or a value interpolated
// from the samples around it with the configuration of the node (Part 11
// §6.5.5.2).
func TestHistorian_ReadAtTime(t *testing.T) {
	h := NewHistorian()
	n := ua.NewStringNodeID(2, "at")
	h.EnableNode(n, 10)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	histFill(h, n, base, 3)
	at := []time.Time{base.Add(1500 * time.Millisecond), base.Add(time.Second), base.Add(-time.Second), base.Add(3 * time.Second)}
	read := func(simple bool) []*ua.DataValue {
		t.Helper()
		res, err := h.ReadAtTime(n, at, simple)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.StatusCode)
		dvs := res.HistoryData.Value.(*ua.HistoryData).DataValues
		require.Len(t, dvs, len(at))
		for i, dv := range dvs {
			require.True(t, at[i].Equal(dv.SourceTimestamp))
		}
		return dvs
	}
	const interpolated = ua.StatusCodeInfoTypeDataValue | ua.StatusCodeHistorianInterpolated
	dvs := read(false)
	require.Equal(t, 1.5, dvs[0].Value.Value())
	require.Equal(t, interpolated, dvs[0].Status&interpolated)
	require.Equal(t, 1.0, dvs[1].Value.Value())
	require.Zero(t, dvs[1].Status&interpolated, "Raw")
	require.Equal(t, ua.StatusBadNoData, dvs[2].Status, "before the first sample")
	require.Equal(t, 2.0, dvs[3].Value.Value(), "extrapolated")
	require.Equal(t, ua.StatusUncertainDataSubNormal|interpolated, dvs[3].Status)
	dvs = read(true)
	require.Equal(t, 1.5, dvs[0].Value.Value())
	require.Equal(t, ua.StatusBadNoData, dvs[3].Status, "no Simple Bounding Value after the last sample")
	h.SetAggregateConfig(n, aggregate.Config{Stepped: true, PercentDataBad: 100, PercentDataGood: 100})
	require.Equal(t, 1.0, read(false)[0].Value.Value())

	res, err := h.ReadAtTime(ua.NewStringNodeID(2, "nope"), at, false)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadHistoryOperationUnsupported, res.StatusCode)
}

// processedPages reads the Average of n in intervals of one second from start
// to end, following the continuation points, and returns the values per
// response.
func processedPages(t *testing.T, svc *AttributeService, n *ua.NodeID, start, end time.Time) (pages [][]*ua.DataValue) {
	t.Helper()
	details := &ua.ReadProcessedDetails{
		StartTime: start, EndTime: end, ProcessingInterval: 1000,
		AggregateType: []*ua.NodeID{ua.NewNumericNodeID(0, id.AggregateFunctionAverage)},
	}
	var cp []byte
	for first := true; first || len(cp) > 0; first = false {
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{
			RequestHeader:      reqHeader(),
			HistoryReadDetails: ua.NewExtensionObject(details),
			NodesToRead:        []*ua.HistoryReadValueID{{NodeID: n, ContinuationPoint: cp}},
		}, 1)
		require.NoError(t, err)
		res := resp.(*ua.HistoryReadResponse).Results[0]
		require.Equal(t, ua.StatusOK, res.StatusCode)
		pages = append(pages, res.HistoryData.Value.(*ua.HistoryData).DataValues)
		cp = res.ContinuationPoint
	}
	return pages
}

// TestHistoryRead_ProcessedPages: a processed read with more intervals than
// one response has goes on with a continuation point ("The standard
// ContinuationPoint rules (see 6.3) apply", Part 11 §6.5.4.2), and its values
// are those of one response, also when a provider does not calculate.
func TestHistoryRead_ProcessedPages(t *testing.T) {
	const intervals = 2*maxProcessedIntervals + 5
	n := ua.NewStringNodeID(2, "pages")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(intervals * time.Second)
	var values []*ua.DataValue
	for i := range 50 {
		values = append(values, &ua.DataValue{
			EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(float64(i)),
			SourceTimestamp: start.Add(time.Duration(i) * 400 * time.Second),
		})
	}
	h := NewHistorian()
	h.EnableNode(n, 100)
	for _, dv := range values {
		h.RecordValue(n, dv)
	}
	for name, p := range map[string]HistoryProvider{"historian": h, "raw": &rawProvider{values: values}} {
		t.Run(name, func(t *testing.T) {
			svc := &AttributeService{srv: newTestServer()}
			svc.srv.SetHistorian(p)
			for _, reverse := range []bool{false, true} {
				from, to := start, end
				if reverse {
					from, to = end, start
				}
				res, err := h.ReadProcessed(n, from, to, 1000, ua.NewNumericNodeID(0, id.AggregateFunctionAverage), nil)
				require.NoError(t, err)
				want := res.HistoryData.Value.(*ua.HistoryData).DataValues
				require.Len(t, want, intervals)
				pages := processedPages(t, svc, n, from, to)
				require.Len(t, pages, 3)
				require.Len(t, pages[0], maxProcessedIntervals)
				require.Len(t, pages[1], maxProcessedIntervals)
				require.Len(t, pages[2], 5)
				got := append(append(pages[0], pages[1]...), pages[2]...)
				require.Equal(t, want, got)
			}
			require.Len(t, processedPages(t, svc, n, start, start.Add(maxProcessedIntervals*time.Second)), 1, "they fit")
			require.Zero(t, svc.srv.historyCPs.cps.len())
		})
	}
}

// TestHistoryRead_ProcessedPoint: the point of a processed read is released,
// and is not one of another read.
func TestHistoryRead_ProcessedPoint(t *testing.T) {
	n := ua.NewStringNodeID(2, "point")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := NewHistorian()
	h.EnableNode(n, 100)
	histFill(h, n, start, 3)
	svc := &AttributeService{srv: newTestServer()}
	svc.srv.SetHistorian(h)
	details := &ua.ReadProcessedDetails{
		StartTime: start, EndTime: start.Add((maxProcessedIntervals + 1) * time.Second), ProcessingInterval: 1000,
		AggregateType: []*ua.NodeID{ua.NewNumericNodeID(0, id.AggregateFunctionCount)},
	}
	read := func(d any, cp []byte, release bool) *ua.HistoryReadResult {
		t.Helper()
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{
			RequestHeader:             reqHeader(),
			HistoryReadDetails:        ua.NewExtensionObject(d),
			ReleaseContinuationPoints: release,
			NodesToRead:               []*ua.HistoryReadValueID{{NodeID: n, ContinuationPoint: cp}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.HistoryReadResponse).Results[0]
	}
	cp := read(details, nil, false).ContinuationPoint
	require.NotEmpty(t, cp)
	raw := &ua.ReadRawModifiedDetails{StartTime: start, EndTime: start.Add(time.Hour)}
	require.Equal(t, ua.StatusBadContinuationPointInvalid, read(raw, cp, false).StatusCode)

	cp = read(details, nil, false).ContinuationPoint
	require.Equal(t, ua.StatusOK, read(details, cp, true).StatusCode)
	require.Equal(t, ua.StatusBadContinuationPointInvalid, read(details, cp, false).StatusCode)
	require.Zero(t, svc.srv.historyCPs.cps.len())
}

// TestHistoryRead_DataParameters: the parameters of a HistoryRead of data that
// are refused for all nodes, and the indexRange the server does not
// support.
func TestHistoryRead_DataParameters(t *testing.T) {
	n := ua.NewStringNodeID(2, "params")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h := NewHistorian()
	h.EnableNode(n, 100)
	histFill(h, n, start, 3)
	svc := &AttributeService{srv: newTestServer()}
	svc.srv.SetHistorian(h)
	read := func(d any, ttr ua.TimestampsToReturn, indexRange string) *ua.HistoryReadResponse {
		t.Helper()
		resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{
			RequestHeader: reqHeader(), HistoryReadDetails: ua.NewExtensionObject(d), TimestampsToReturn: ttr,
			NodesToRead: []*ua.HistoryReadValueID{{NodeID: n, IndexRange: indexRange}},
		}, 1)
		require.NoError(t, err)
		return resp.(*ua.HistoryReadResponse)
	}
	end := start.Add(time.Hour)
	for _, tc := range []struct {
		name    string
		details any
		ttr     ua.TimestampsToReturn
		want    ua.StatusCode
	}{
		{"neither timestamp", &ua.ReadRawModifiedDetails{StartTime: start, EndTime: end}, ua.TimestampsToReturnNeither, ua.StatusBadTimestampsToReturnInvalid},
		{"no timestamps", &ua.ReadAtTimeDetails{}, ua.TimestampsToReturnInvalid, ua.StatusBadTimestampsToReturnInvalid},
		{"nothing", &ua.ReadRawModifiedDetails{}, ua.TimestampsToReturnBoth, ua.StatusBadHistoryOperationInvalid},
		{"one time only", ua.ReadRawModifiedDetails{EndTime: end}, ua.TimestampsToReturnBoth, ua.StatusBadHistoryOperationInvalid},
		{"a count only", &ua.ReadRawModifiedDetails{NumValuesPerNode: 1}, ua.TimestampsToReturnBoth, ua.StatusBadHistoryOperationInvalid},
		{"bounds of modified values", &ua.ReadRawModifiedDetails{StartTime: start, EndTime: end, IsReadModified: true, ReturnBounds: true}, ua.TimestampsToReturnBoth, ua.StatusBadInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := read(tc.details, tc.ttr, "")
			require.Equal(t, tc.want, resp.ResponseHeader.ServiceResult)
			require.Empty(t, resp.Results)
		})
	}
	resp := read(&ua.ReadRawModifiedDetails{StartTime: start, EndTime: end}, ua.TimestampsToReturnSource, "0:1")
	require.Equal(t, ua.StatusBadNotSupported, resp.Results[0].StatusCode)
	resp = read(&ua.ReadRawModifiedDetails{StartTime: start, EndTime: end}, ua.TimestampsToReturnSource, "")
	require.Equal(t, []float64{0, 1, 2}, histValues(t, resp.Results[0]))
}
