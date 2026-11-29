// SPDX-License-Identifier: MIT

package server

import (
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// updHistory is a Historian with a node of at most size samples, one per
// second with its number as the value, and the time base of the first.
func updHistory(size, samples int) (h *Historian, n *ua.NodeID, base time.Time) {
	h, n = NewHistorian(), ua.NewStringNodeID(2, "upd")
	base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h.EnableNode(n, size)
	histFill(h, n, base, samples)
	return h, n, base
}

func updValue(base time.Time, sec float64, v float64) *ua.DataValue {
	return &ua.DataValue{
		EncodingMask:    ua.DataValueValue | ua.DataValueSourceTimestamp,
		Value:           ua.MustVariant(v),
		SourceTimestamp: base.Add(time.Duration(sec * float64(time.Second))),
	}
}

// modsOf returns the modifications of n as "value, type", in the order of
// their times.
func modsOf(t *testing.T, h *Historian, n *ua.NodeID) (values []float64, types []ua.HistoryUpdateType) {
	t.Helper()
	res, err := h.ReadModified(n, time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), 0, nil)
	require.NoError(t, err)
	md := res.HistoryData.Value.(*ua.HistoryModifiedData)
	for i, dv := range md.DataValues {
		values = append(values, dv.Value.Value().(float64))
		types = append(types, md.ModificationInfos[i].UpdateType)
	}
	return values, types
}

// TestHistorian_UpdateData_OutOfRange: "If the Time does not fall within range
// that can be stored then the related operationResults entry shall indicate
// Bad_OutOfRange" (Part 11 §6.9.2.2, §6.9.2.4): a time older than all of a
// full history, which would drop the value at once.
func TestHistorian_UpdateData_OutOfRange(t *testing.T) {
	h, n, base := updHistory(3, 3)
	old := []*ua.DataValue{updValue(base, -1, 9)}
	for _, perform := range []ua.PerformUpdateType{ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeUpdate} {
		require.Equal(t, []ua.StatusCode{ua.StatusBadOutOfRange}, h.UpdateData(n, perform, old).OperationResults, perform)
	}
	values, _ := modsOf(t, h, n)
	require.Empty(t, values)
	// One that is newer than the oldest takes its place.
	require.Equal(t, []ua.StatusCode{ua.StatusGoodEntryInserted},
		h.UpdateData(n, ua.PerformUpdateTypeUpdate, []*ua.DataValue{updValue(base, 0.5, 5)}).OperationResults)
	require.Len(t, h.stores[n.String()].samples, 3)
	require.Equal(t, -1, findSampleIndex(h.stores[n.String()].samples, base))
	// A history that is not full stores any time.
	h, n, base = updHistory(4, 3)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, h.UpdateData(n, ua.PerformUpdateTypeInsert, []*ua.DataValue{updValue(base, -1, 9)}).OperationResults)
	require.Equal(t, []ua.StatusCode{ua.StatusBadInvalidArgument},
		h.UpdateData(n, ua.PerformUpdateTypeRemove, []*ua.DataValue{updValue(base, 0, 9)}).OperationResults, "§6.9.2.1")
}

// TestHistorian_UpdateData_ServerTimestamp: a value without a ServerTimestamp
// gets the time it was received, one with it keeps it (Part 4 §7.11.4); the
// value of the client is not changed.
func TestHistorian_UpdateData_ServerTimestamp(t *testing.T) {
	h, n, base := updHistory(10, 1)
	own := updValue(base, 2, 2)
	own.ServerTimestamp = base.Add(time.Minute)
	own.EncodingMask |= ua.DataValueServerTimestamp
	in := []*ua.DataValue{updValue(base, 0, 1), updValue(base, 1, 1), own}
	h.UpdateData(n, ua.PerformUpdateTypeUpdate, in)
	require.Zero(t, in[0].ServerTimestamp)
	samples := h.stores[n.String()].samples
	require.Len(t, samples, 3)
	for _, s := range samples[:2] {
		require.WithinDuration(t, time.Now(), s.ServerTimestamp, time.Minute)
		require.NotZero(t, s.EncodingMask&ua.DataValueServerTimestamp)
	}
	require.Equal(t, base.Add(time.Minute), samples[2].ServerTimestamp)
	h.UpdateData(n, ua.PerformUpdateTypeReplace, []*ua.DataValue{updValue(base, 2, 3)})
	require.WithinDuration(t, time.Now(), samples[2].ServerTimestamp, time.Minute)
}

// TestHistorian_DeleteRaw_Modifications: a deleted value is a ModifiedValue
// (Part 11 §3.1.7), with the HistoryUpdateType Delete and "the old value that
// was changed" (§6.5.3.3).
func TestHistorian_DeleteRaw_Modifications(t *testing.T) {
	h, n, base := updHistory(10, 4)
	require.Equal(t, ua.StatusOK, h.DeleteRawModified(n, false, base.Add(time.Second), base.Add(3*time.Second)).StatusCode)
	values, types := modsOf(t, h, n)
	require.Equal(t, []float64{1, 2}, values)
	require.Equal(t, []ua.HistoryUpdateType{ua.HistoryUpdateTypeDelete, ua.HistoryUpdateTypeDelete}, types)
	require.Equal(t, ua.StatusBadNoData, h.DeleteRawModified(n, false, base.Add(time.Second), base.Add(3*time.Second)).StatusCode)
	values, _ = modsOf(t, h, n)
	require.Len(t, values, 2, "nothing was deleted")
	// A new history has none.
	h.EnableNode(n, 10)
	values, _ = modsOf(t, h, n)
	require.Empty(t, values)
}

// TestHistorian_DeleteModified: "Setting isDeleteModified = TRUE deletes all
// Modified entries from the history database for the specified time domain",
// and no raw value; "If no data is found in the time range ... Bad_NoData"
// (Part 11 §6.9.5.3). The end is excluded, and startTime = endTime is the
// value at startTime (§6.9.5.1).
func TestHistorian_DeleteModified(t *testing.T) {
	h, n, base := updHistory(10, 4)
	sec := func(s int) time.Time { return base.Add(time.Duration(s) * time.Second) }
	for i := range 2 {
		for s := range 4 {
			h.UpdateData(n, ua.PerformUpdateTypeReplace, []*ua.DataValue{updValue(base, float64(s), float64(10*i+s))})
		}
	}
	del := func(from, to int) ua.StatusCode {
		return h.DeleteRawModified(n, true, sec(from), sec(to)).StatusCode
	}
	count := func() int { values, _ := modsOf(t, h, n); return len(values) }
	require.Equal(t, 8, count())
	require.Equal(t, ua.StatusBadNoData, del(4, 9))
	require.Equal(t, ua.StatusOK, del(1, 3))
	require.Equal(t, 4, count())
	require.Equal(t, ua.StatusBadNoData, del(1, 3))
	require.Equal(t, ua.StatusOK, del(3, 3))
	values, _ := modsOf(t, h, n)
	require.Equal(t, []float64{0, 0}, values)
	require.Len(t, h.stores[n.String()].samples, 4, "no raw value is deleted")
	require.Equal(t, ua.StatusBadHistoryOperationUnsupported, h.DeleteRawModified(ua.NewStringNodeID(2, "none"), true, base, sec(9)).StatusCode)
	require.Equal(t, ua.StatusOK, del(0, 1))
	require.Zero(t, count())
}

// TestHistorian_Modifications_Bounded: as many modifications as samples are
// kept, the most recent ones.
func TestHistorian_Modifications_Bounded(t *testing.T) {
	h, n, base := updHistory(3, 1)
	for i := range 10 {
		h.UpdateData(n, ua.PerformUpdateTypeReplace, []*ua.DataValue{updValue(base, 0, float64(100+i))})
	}
	values, _ := modsOf(t, h, n)
	require.Equal(t, []float64{108, 107, 106}, values)
}

// TestHistorian_DeleteAtTime_All: DeleteAtTime "deletes all raw values,
// ModifiedValues, and Annotations in the history database for the specified
// timestamps" (Part 11 §6.9.6.2).
func TestHistorian_DeleteAtTime_All(t *testing.T) {
	h, n, base := updHistory(10, 3)
	sec := func(s int) time.Time { return base.Add(time.Duration(s) * time.Second) }
	// A second value of the same timestamp, as RecordValue stores it.
	h.RecordValue(n, updValue(base, 1, 11))
	h.UpdateData(n, ua.PerformUpdateTypeReplace, []*ua.DataValue{updValue(base, 1, 12), updValue(base, 2, 22)})
	h.UpdateAnnotations(n, ua.PerformUpdateTypeInsert, []*ua.DataValue{
		annotationValue(&ua.Annotation{Message: "a"}, sec(1)), annotationValue(&ua.Annotation{Message: "b"}, sec(2)), annotationValue(&ua.Annotation{Message: "c"}, sec(7))})
	res := h.DeleteAtTime(n, []time.Time{sec(1), sec(1), sec(7), sec(5)})
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadNoEntryExists, ua.StatusOK, ua.StatusBadNoEntryExists}, res.OperationResults)
	require.Equal(t, -1, findSampleIndex(h.stores[n.String()].samples, sec(1)))
	require.Len(t, h.stores[n.String()].samples, 2)
	values, _ := modsOf(t, h, n)
	require.Equal(t, []float64{2}, values, "the modification at 1 s went, and the delete is none")
	require.Len(t, h.annotations[n.String()].samples, 1)
	// The modification of a deleted value alone is an entry too.
	h.DeleteRawModified(n, false, sec(2), sec(2))
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, h.DeleteAtTime(n, []time.Time{sec(2)}).OperationResults)
	values, _ = modsOf(t, h, n)
	require.Empty(t, values)
}

// TestHistorian_ReadRaw_ModifiedExtraData: "Whenever a Server has modified
// data available for an entry in the historical collection it shall set the
// ExtraData bit in the StatusCode" (Part 11 §3.1.7).
func TestHistorian_ReadRaw_ModifiedExtraData(t *testing.T) {
	h, n, base := updHistory(10, 3)
	h.UpdateData(n, ua.PerformUpdateTypeReplace, []*ua.DataValue{updValue(base, 1, 11)})
	extra := ua.StatusCodeHistorianExtraData | ua.StatusCodeInfoTypeDataValue
	read := func(start, end time.Time) (out []ua.StatusCode) {
		res, err := h.ReadRaw(n, start, end, 0, true, nil)
		require.NoError(t, err)
		for _, dv := range res.HistoryData.Value.(*ua.HistoryData).DataValues {
			out = append(out, dv.Status)
		}
		return out
	}
	require.Equal(t, []ua.StatusCode{ua.StatusOK, extra, ua.StatusOK, ua.StatusBadBoundNotFound}, read(base, base.Add(time.Minute)))
	require.Equal(t, ua.StatusOK, h.stores[n.String()].samples[1].Status, "the stored value is not changed")
	// No entry is left at the time of a deleted value: the bound is not found.
	h.DeleteRawModified(n, false, base.Add(2*time.Second), base.Add(2*time.Second))
	require.Equal(t, []ua.StatusCode{extra, ua.StatusBadBoundNotFound}, read(base.Add(time.Second), base.Add(2*time.Second)))
}
