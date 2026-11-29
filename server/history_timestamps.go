// SPDX-License-Identifier: MIT

package server

import (
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// historyTimestamps applies the TimestampsToReturn of a HistoryRead to the
// values of a result: "SOURCE Return the SourceTimestamp. SERVER Return the
// ServerTimestamp. BOTH Return both the SourceTimestamp and ServerTimestamp"
// (Part 11 §4.5). With needServer a value the provider has no ServerTimestamp
// of is Bad_TimestampNotSupported, "at the operation level" (§4.5); false is
// a processed read, whose values have the source timestamp only (Part 13
// §5.4.3.1). The values are copied, as the provider may return those it
// stores.
func historyTimestamps(res *ua.HistoryReadResult, ttr ua.TimestampsToReturn, needServer bool) (*ua.HistoryReadResult, bool) {
	if res == nil || isBad(res.StatusCode) || res.HistoryData == nil {
		return res, true
	}
	var values []*ua.DataValue
	switch d := res.HistoryData.Value.(type) {
	case *ua.HistoryData:
		values = d.DataValues
	case *ua.HistoryModifiedData:
		values = d.DataValues
	}
	out := make([]*ua.DataValue, len(values))
	for i, dv := range values {
		if dv == nil {
			continue
		}
		c := cloneDataValue(dv)
		if needServer && ttr != ua.TimestampsToReturnSource && c.ServerTimestamp.IsZero() {
			if !noStoredValue(c) {
				return &ua.HistoryReadResult{StatusCode: ua.StatusBadTimestampNotSupported}, false
			}
			// "Any reference to timestamps in this context throughout this
			// document will represent either ServerTimestamp or
			// SourceTimestamp as dictated by the type requested" (Part 11
			// §4.5).
			c.ServerTimestamp = c.SourceTimestamp
		}
		setTimestamps(c, ttr != ua.TimestampsToReturnServer, ttr != ua.TimestampsToReturnSource)
		out[i] = c
	}
	cp := *res
	switch d := res.HistoryData.Value.(type) {
	case *ua.HistoryData:
		cp.HistoryData = ua.NewExtensionObject(&ua.HistoryData{DataValues: out})
	case *ua.HistoryModifiedData:
		cp.HistoryData = ua.NewExtensionObject(&ua.HistoryModifiedData{DataValues: out, ModificationInfos: d.ModificationInfos})
	}
	return &cp, true
}

// returnTimestamps is the result of a read with the timestamps of ttr. The
// continuation point of one that is refused is released.
func returnTimestamps(h HistoryProvider, res *ua.HistoryReadResult, ttr ua.TimestampsToReturn, needServer bool) *ua.HistoryReadResult {
	out, ok := historyTimestamps(res, ttr, needServer)
	if !ok && len(res.ContinuationPoint) > 0 {
		h.ReleaseContinuation(res.ContinuationPoint)
	}
	return out
}

// noStoredValue reports whether dv is none of the values of the history: a
// calculated or interpolated one (Part 4 §7.38.1, Table 177), or the tuple
// for a time without a value.
func noStoredValue(dv *ua.DataValue) bool {
	if dv.Status == ua.StatusBadNoData || dv.Status == ua.StatusBadBoundNotFound {
		return true
	}
	if dv.Status&ua.StatusCodeInfoTypeDataValue == 0 {
		return false
	}
	loc := dv.Status & ua.StatusCodeHistorianDataLocation
	return loc == ua.StatusCodeHistorianCalculated || loc == ua.StatusCodeHistorianInterpolated
}

// setTimestamps keeps the timestamps of dv that are wanted.
func setTimestamps(dv *ua.DataValue, source, server bool) {
	dv.EncodingMask &^= ua.DataValueSourceTimestamp | ua.DataValueSourcePicoseconds | ua.DataValueServerTimestamp | ua.DataValueServerPicoseconds
	if source && !dv.SourceTimestamp.IsZero() {
		dv.EncodingMask |= ua.DataValueSourceTimestamp
		if dv.SourcePicoseconds != 0 {
			dv.EncodingMask |= ua.DataValueSourcePicoseconds
		}
	} else {
		dv.SourceTimestamp, dv.SourcePicoseconds = time.Time{}, 0
	}
	if server && !dv.ServerTimestamp.IsZero() {
		dv.EncodingMask |= ua.DataValueServerTimestamp
		if dv.ServerPicoseconds != 0 {
			dv.EncodingMask |= ua.DataValueServerPicoseconds
		}
	} else {
		dv.ServerTimestamp, dv.ServerPicoseconds = time.Time{}, 0
	}
}
