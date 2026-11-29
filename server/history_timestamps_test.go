// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// sourceHistory is a history backend that keeps the SourceTimestamps only.
type sourceHistory struct {
	*Historian
	released [][]byte
}

func (h *sourceHistory) strip(res *ua.HistoryReadResult, err error) (*ua.HistoryReadResult, error) {
	if err != nil || res.HistoryData == nil {
		return res, err
	}
	var values []*ua.DataValue
	switch d := res.HistoryData.Value.(type) {
	case *ua.HistoryData:
		values = d.DataValues
	case *ua.HistoryModifiedData:
		values = d.DataValues
	}
	for i, dv := range values {
		c := *dv
		setTimestamps(&c, true, false)
		values[i] = &c
	}
	return res, nil
}

func (h *sourceHistory) ReadRaw(n *ua.NodeID, start, end time.Time, num uint32, bounds bool, cp []byte) (*ua.HistoryReadResult, error) {
	return h.strip(h.Historian.ReadRaw(n, start, end, num, bounds, cp))
}

func (h *sourceHistory) ReadModified(n *ua.NodeID, start, end time.Time, num uint32, cp []byte) (*ua.HistoryReadResult, error) {
	return h.strip(h.Historian.ReadModified(n, start, end, num, cp))
}

func (h *sourceHistory) ReadAtTime(n *ua.NodeID, times []time.Time, simple bool) (*ua.HistoryReadResult, error) {
	return h.strip(h.Historian.ReadAtTime(n, times, simple))
}

func (h *sourceHistory) ReleaseContinuation(cp []byte) {
	h.released = append(h.released, cp)
	h.Historian.ReleaseContinuation(cp)
}

func historyReadWith(t *testing.T, svc *AttributeService, ttr ua.TimestampsToReturn, details any, n *ua.NodeID) *ua.HistoryReadResult {
	t.Helper()
	resp, err := svc.HistoryRead(context.Background(), nil, &ua.HistoryReadRequest{
		RequestHeader: reqHeader(), TimestampsToReturn: ttr,
		HistoryReadDetails: ua.NewExtensionObject(details),
		NodesToRead:        []*ua.HistoryReadValueID{{NodeID: n}},
	}, 1)
	require.NoError(t, err)
	return resp.(*ua.HistoryReadResponse).Results[0]
}

func resultValues(t *testing.T, res *ua.HistoryReadResult) []*ua.DataValue {
	t.Helper()
	switch d := res.HistoryData.Value.(type) {
	case *ua.HistoryData:
		return d.DataValues
	case *ua.HistoryModifiedData:
		require.Len(t, d.ModificationInfos, len(d.DataValues))
		return d.DataValues
	}
	require.Fail(t, "no values")
	return nil
}

var timestampReads = []ua.TimestampsToReturn{ua.TimestampsToReturnSource, ua.TimestampsToReturnServer, ua.TimestampsToReturnBoth}

// requireTimestamps checks that dv has the timestamps of ttr and no other, in
// its fields and on the wire.
func requireTimestamps(t *testing.T, ttr ua.TimestampsToReturn, dv *ua.DataValue) {
	t.Helper()
	b, err := dv.Encode()
	require.NoError(t, err)
	wire := new(ua.DataValue)
	_, err = wire.Decode(b)
	require.NoError(t, err)
	for _, v := range []*ua.DataValue{dv, wire} {
		require.Equal(t, ttr != ua.TimestampsToReturnServer, !v.SourceTimestamp.IsZero(), "%v SourceTimestamp", ttr)
		require.Equal(t, ttr != ua.TimestampsToReturnSource, !v.ServerTimestamp.IsZero(), "%v ServerTimestamp", ttr)
	}
}

// TestHistoryRead_TimestampsToReturn: "SOURCE Return the SourceTimestamp.
// SERVER Return the ServerTimestamp. BOTH Return both" (Part 11 §4.5), in
// raw, modified, at-time and annotation reads; the history is not changed.
func TestHistoryRead_TimestampsToReturn(t *testing.T) {
	s, svc, h, v := dataHistoryServer(t)
	require.NoError(t, s.EnableAnnotations(v.ID()))
	stored := h.stores[v.ID().String()].samples
	at := stored[0].SourceTimestamp
	stored[0].SourcePicoseconds, stored[0].ServerPicoseconds = 10, 20
	require.Equal(t, ua.StatusOK, historyUpdate(t, svc, &ua.UpdateDataDetails{NodeID: v.ID(), PerformInsertReplace: ua.PerformUpdateTypeReplace,
		UpdateValues: []*ua.DataValue{{EncodingMask: ua.DataValueValue | ua.DataValueSourceTimestamp, Value: ua.MustVariant(int32(7)), SourceTimestamp: stored[1].SourceTimestamp}}})[0].StatusCode)
	require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted}, updateAnn(t, svc, v.ID(), ua.PerformUpdateTypeInsert, annotationValue(&ua.Annotation{Message: "m"}, at)).OperationResults)
	prop := s.annotationsProperty(v).ID()
	raw := &ua.ReadRawModifiedDetails{StartTime: at.Add(-time.Minute), EndTime: time.Now(), ReturnBounds: true}
	modified := &ua.ReadRawModifiedDetails{IsReadModified: true, StartTime: at, EndTime: time.Now()}
	for _, ttr := range timestampReads {
		for _, x := range []struct {
			name    string
			node    *ua.NodeID
			details any
			values  int
		}{
			{"raw with bounds", v.ID(), raw, 5},
			{"modified", v.ID(), modified, 1},
			{"at time", v.ID(), &ua.ReadAtTimeDetails{ReqTimes: []time.Time{at, at.Add(30 * time.Second), at.Add(-time.Hour)}}, 3},
			{"at time, simple bounds", v.ID(), &ua.ReadAtTimeDetails{UseSimpleBounds: true, ReqTimes: []time.Time{at.Add(30 * time.Second)}}, 1},
			{"annotations", v.ID(), &ua.ReadAnnotationDataDetails{ReqTimes: []time.Time{at, at.Add(time.Hour)}}, 2},
			{"raw annotations", prop, &ua.ReadRawModifiedDetails{StartTime: at, EndTime: time.Now()}, 1},
		} {
			res := historyReadWith(t, svc, ttr, x.details, x.node)
			require.Equal(t, ua.StatusOK, res.StatusCode, x.name)
			values := resultValues(t, res)
			require.Len(t, values, x.values, x.name)
			for _, dv := range values {
				requireTimestamps(t, ttr, dv)
			}
		}
	}
	dv := resultValues(t, historyReadWith(t, svc, ua.TimestampsToReturnBoth, raw, v.ID()))[1]
	require.Equal(t, []uint16{10, 20}, []uint16{dv.SourcePicoseconds, dv.ServerPicoseconds})
	require.NotZero(t, dv.EncodingMask&ua.DataValueSourcePicoseconds)
	require.NotZero(t, dv.EncodingMask&ua.DataValueServerPicoseconds)
	require.False(t, stored[0].SourceTimestamp.IsZero() || stored[0].ServerTimestamp.IsZero(), "the history is not changed")

	// The time of a bound that was not found is the one asked for.
	for _, ttr := range timestampReads {
		first := resultValues(t, historyReadWith(t, svc, ttr, raw, v.ID()))[0]
		require.Equal(t, ua.StatusBadBoundNotFound, first.Status)
		want := first.SourceTimestamp
		if ttr == ua.TimestampsToReturnServer {
			want = first.ServerTimestamp
		}
		require.True(t, want.Equal(raw.StartTime))
	}
}

// TestHistoryRead_TimestampNotSupported: "If a request is made requesting both
// ServerTimestamp and SourceTimestamp and the Server is only collecting the
// SourceTimestamp, the Server shall return Bad_TimestampNotSupported", at the
// operation level (Part 11 §4.5). The values the server calculates have both.
func TestHistoryRead_TimestampNotSupported(t *testing.T) {
	s, svc, h, v := dataHistoryServer(t)
	backend := &sourceHistory{Historian: h}
	s.SetHistorian(backend)
	stored := h.stores[v.ID().String()].samples
	at := stored[0].SourceTimestamp
	h.UpdateData(v.ID(), ua.PerformUpdateTypeReplace, []*ua.DataValue{cloneDataValue(stored[1])})
	for _, details := range []any{
		&ua.ReadRawModifiedDetails{StartTime: at, EndTime: time.Now()},
		&ua.ReadRawModifiedDetails{IsReadModified: true, StartTime: at, EndTime: time.Now()},
		&ua.ReadAtTimeDetails{ReqTimes: []time.Time{at}},
	} {
		for _, ttr := range timestampReads {
			res := historyReadWith(t, svc, ttr, details, v.ID())
			if ttr == ua.TimestampsToReturnSource {
				require.Equal(t, ua.StatusOK, res.StatusCode)
				continue
			}
			require.Equal(t, ua.StatusBadTimestampNotSupported, res.StatusCode, "%v %T", ttr, details)
			require.Nil(t, res.HistoryData)
		}
	}
	require.Empty(t, backend.released)
	// The continuation point of a refused read is released.
	res := historyReadWith(t, svc, ua.TimestampsToReturnBoth, &ua.ReadRawModifiedDetails{StartTime: at, EndTime: time.Now(), NumValuesPerNode: 1}, v.ID())
	require.Equal(t, ua.StatusBadTimestampNotSupported, res.StatusCode)
	require.Empty(t, res.ContinuationPoint)
	require.Len(t, backend.released, 1)
	require.Empty(t, h.continuations)
	// Interpolated values, and a time without a value.
	res = historyReadWith(t, svc, ua.TimestampsToReturnBoth, &ua.ReadAtTimeDetails{ReqTimes: []time.Time{at.Add(time.Second), at.Add(-time.Hour)}}, v.ID())
	require.Equal(t, ua.StatusOK, res.StatusCode)
	for _, dv := range resultValues(t, res) {
		requireTimestamps(t, ua.TimestampsToReturnBoth, dv)
	}
}

// TestHistoryTimestamps_Processed: the values of a processed read have the
// source timestamp only (Part 13 §5.4.3.1).
func TestHistoryTimestamps_Processed(t *testing.T) {
	_, svc, h, v := dataHistoryServer(t)
	at := h.stores[v.ID().String()].samples[0].SourceTimestamp
	details := &ua.ReadProcessedDetails{StartTime: at, EndTime: at.Add(2 * time.Minute), ProcessingInterval: 60000,
		AggregateType: []*ua.NodeID{ua.NewNumericNodeID(0, id.AggregateFunctionCount)}}
	for _, ttr := range []ua.TimestampsToReturn{ua.TimestampsToReturnSource, ua.TimestampsToReturnBoth} {
		res := historyReadWith(t, svc, ttr, details, v.ID())
		require.Equal(t, ua.StatusOK, res.StatusCode)
		for _, dv := range resultValues(t, res) {
			requireTimestamps(t, ua.TimestampsToReturnSource, dv)
		}
	}
}

// Results without values, and the values a provider should not return, pass.
func TestHistoryTimestamps_Results(t *testing.T) {
	for _, res := range []*ua.HistoryReadResult{nil, {StatusCode: ua.StatusBadNoData, HistoryData: ua.NewExtensionObject(&ua.HistoryData{})}, {}} {
		require.Same(t, res, returnTimestamps(nil, res, ua.TimestampsToReturnBoth, true))
	}
	other := &ua.HistoryReadResult{HistoryData: ua.NewExtensionObject(&ua.Argument{})}
	require.Equal(t, other, returnTimestamps(nil, other, ua.TimestampsToReturnBoth, true))
	res := returnTimestamps(nil, &ua.HistoryReadResult{HistoryData: ua.NewExtensionObject(&ua.HistoryData{DataValues: []*ua.DataValue{nil}})}, ua.TimestampsToReturnBoth, true)
	require.Equal(t, []*ua.DataValue{nil}, res.HistoryData.Value.(*ua.HistoryData).DataValues)

	now := time.Now()
	info := ua.StatusCodeInfoTypeDataValue
	for st, want := range map[ua.StatusCode]bool{
		ua.StatusOK: false, ua.StatusBad: false, info: false, ua.StatusBadNoData: true, ua.StatusBadBoundNotFound: true,
		info | ua.StatusCodeHistorianCalculated: true, info | ua.StatusCodeHistorianInterpolated: true,
		info | ua.StatusCodeHistorianDataLocation: false, ua.StatusCodeHistorianCalculated: false,
	} {
		_, ok := historyTimestamps(&ua.HistoryReadResult{HistoryData: ua.NewExtensionObject(&ua.HistoryData{DataValues: []*ua.DataValue{{Status: st, SourceTimestamp: now}}})}, ua.TimestampsToReturnServer, true)
		require.Equal(t, want, ok, "%#x", uint32(st))
	}
}
