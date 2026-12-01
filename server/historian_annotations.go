// SPDX-License-Identifier: MIT

package server

import (
	"time"

	"github.com/otfabric/go-opcua/ua"
)

var _ AnnotationHistoryProvider = (*Historian)(nil)

// UpdateAnnotations implements [AnnotationHistoryProvider]: the Historian
// keeps the Annotations of the nodes of its EnableNode, as many as their
// samples, one per SourceTimestamp (Part 11 §6.9.3.2). Per value
// (OperationResults, Part 11 §6.9.3.3 to §6.9.3.6):
//   - Insert: Bad_EntryExists when an Annotation has the timestamp; else
//     insert, Good_EntryInserted
//   - Replace: Bad_NoEntryExists when none has it; else replace,
//     Good_EntryReplaced
//   - Update: replace (Good_EntryReplaced) or insert (Good_EntryInserted)
//   - Remove: Bad_NoEntryExists when none has it; else remove, Good
//
// A full history drops its oldest Annotation for a new one; an Annotation
// older than all of a full history cannot be stored, Bad_OutOfRange. A
// value without a SourceTimestamp, or without an Annotation but for
// Remove, is Bad_InvalidArgument. The ServerTimestamp of an Annotation is the
// time it was received. A node that is not enabled is
// Bad_HistoryOperationUnsupported; a PerformUpdateType that is none of the
// four is Bad_InvalidArgument.
func (h *Historian) UpdateAnnotations(nodeID *ua.NodeID, perform ua.PerformUpdateType, values []*ua.DataValue) *ua.HistoryUpdateResult {
	switch perform {
	case ua.PerformUpdateTypeInsert, ua.PerformUpdateTypeReplace, ua.PerformUpdateTypeUpdate, ua.PerformUpdateTypeRemove:
	default:
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadInvalidArgument}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key := nodeID.String()
	nh, ok := h.stores[key]
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}
	ah := h.annotations[key]
	if ah == nil {
		if h.annotations == nil {
			h.annotations = make(map[string]*nodeHistory)
		}
		ah = &nodeHistory{maxSize: nh.maxSize}
		h.annotations[key] = ah
	}
	ops := make([]ua.StatusCode, len(values))
	for i, dv := range values {
		if dv == nil || dv.SourceTimestamp.IsZero() || perform != ua.PerformUpdateTypeRemove && annotationOf(dv) == nil {
			ops[i] = ua.StatusBadInvalidArgument
			continue
		}
		idx := findSampleIndex(ah.samples, dv.SourceTimestamp)
		switch {
		case perform == ua.PerformUpdateTypeRemove:
			if idx < 0 {
				ops[i] = ua.StatusBadNoEntryExists
				continue
			}
			ah.samples = append(ah.samples[:idx], ah.samples[idx+1:]...)
			ops[i] = ua.StatusOK
		case idx >= 0 && perform == ua.PerformUpdateTypeInsert:
			ops[i] = ua.StatusBadEntryExists
		case idx >= 0:
			ah.samples[idx] = receivedValue(annotationValue(annotationOf(dv), dv.SourceTimestamp))
			ops[i] = ua.StatusGoodEntryReplaced
		case perform == ua.PerformUpdateTypeReplace:
			ops[i] = ua.StatusBadNoEntryExists
		case len(ah.samples) >= ah.maxSize && !dv.SourceTimestamp.After(ah.samples[0].SourceTimestamp):
			ops[i] = ua.StatusBadOutOfRange
		default:
			ah.samples = insertSample(ah.samples, receivedValue(annotationValue(annotationOf(dv), dv.SourceTimestamp)))
			trimSamples(ah)
			ops[i] = ua.StatusGoodEntryInserted
		}
	}
	return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK, OperationResults: ops}
}

// ReadAnnotations implements [AnnotationHistoryProvider]: the Annotation at
// each time, Bad_NoData for a time without one. A node that is not enabled
// is Bad_HistoryOperationUnsupported.
func (h *Historian) ReadAnnotations(nodeID *ua.NodeID, reqTimes []time.Time) (*ua.HistoryReadResult, error) {
	h.mu.Lock()
	key := nodeID.String()
	if _, ok := h.stores[key]; !ok {
		h.mu.Unlock()
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
	}
	stored := h.annotationsOfLocked(key)
	h.mu.Unlock()
	at := make(map[timeKey]*ua.DataValue, len(stored))
	for _, dv := range stored {
		at[keyOfTime(dv.SourceTimestamp)] = dv
	}
	out := make([]*ua.DataValue, len(reqTimes))
	for i, ts := range reqTimes {
		if dv := at[keyOfTime(ts)]; dv != nil {
			out[i] = cloneDataValue(dv)
			continue
		}
		out[i] = &ua.DataValue{
			EncodingMask:    ua.DataValueStatusCode | ua.DataValueSourceTimestamp,
			Status:          ua.StatusBadNoData,
			SourceTimestamp: ts,
		}
	}
	return &ua.HistoryReadResult{
		StatusCode:  ua.StatusOK,
		HistoryData: ua.NewExtensionObject(&ua.HistoryData{DataValues: out}),
	}, nil
}

// ReadRawAnnotations implements [AnnotationHistoryProvider]: the
// Annotations of nodeID from startTime to endTime as [Historian.ReadRaw]
// reads samples, with its continuation points.
func (h *Historian) ReadRawAnnotations(nodeID *ua.NodeID, startTime, endTime time.Time, numValues uint32, continuationPoint []byte) (*ua.HistoryReadResult, error) {
	return h.readRaw(nodeID, true, startTime, endTime, numValues, false, continuationPoint)
}

// annotationsOfLocked returns a copy of the Annotations of a node. Caller
// holds h.mu.
func (h *Historian) annotationsOfLocked(key string) []*ua.DataValue {
	ah := h.annotations[key]
	if ah == nil {
		return nil
	}
	return append([]*ua.DataValue(nil), ah.samples...)
}

// extraTimes returns the times of node key with an Annotation or a
// modification: "Whenever a Server has modified data available for an entry in
// the historical collection it shall set the ExtraData bit in the StatusCode"
// (Part 11 §3.1.7). Caller holds h.mu.
func (h *Historian) extraTimes(key string) map[int64]bool {
	out := make(map[int64]bool)
	for _, a := range h.annotationsOfLocked(key) {
		out[a.SourceTimestamp.UnixNano()] = true
	}
	for _, m := range h.modifications[key] {
		out[m.value.SourceTimestamp.UnixNano()] = true
	}
	return out
}

// withExtraData returns the value of a raw read, with the Extra Data bit when
// there is more at its time.
func withExtraData(extra map[int64]bool, dv *ua.DataValue) *ua.DataValue {
	if dv.Status == ua.StatusBadBoundNotFound || !extra[dv.SourceTimestamp.UnixNano()] {
		return dv
	}
	c := cloneDataValue(dv)
	setExtraData(c)
	return c
}
