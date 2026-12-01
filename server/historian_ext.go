// SPDX-License-Identifier: MIT

package server

import (
	"slices"
	"sort"
	"time"

	"github.com/otfabric/go-opcua/server/aggregate"
	"github.com/otfabric/go-opcua/ua"
)

// Compile-time checks for optional history interfaces on *Historian.
var (
	_ HistoryDataUpdater      = (*Historian)(nil)
	_ RawHistoryDeleter       = (*Historian)(nil)
	_ AtTimeHistoryDeleter    = (*Historian)(nil)
	_ AtTimeHistoryReader     = (*Historian)(nil)
	_ ModifiedHistoryReader   = (*Historian)(nil)
	_ ProcessedIntervalReader = (*Historian)(nil)
	_ AggregateFunctionLister = (*Historian)(nil)
	_ AggregateConfigProvider = (*Historian)(nil)
)

type historyModification struct {
	seq              uint64
	value            *ua.DataValue
	modificationTime time.Time
	updateType       ua.HistoryUpdateType
	userName         string
}

// userHistorian is the Historian for the updates of one user.
type userHistorian struct {
	*Historian
	userName string
}

// ForUser returns the Historian for the updates of the user userName: they go
// to the same histories, and ReadModified has userName as the UserName of
// their ModificationInfos (Part 11 §6.6.3). The server makes the
// HistoryUpdates of the clients with it; those made with the Historian itself
// have no UserName. What it returns has the methods of the Historian.
func (h *Historian) ForUser(userName string) HistoryProvider {
	return userHistorian{Historian: h, userName: userName}
}

// historyForUser returns the provider for the HistoryUpdates of userName. It
// does not ask a HistoryForUser of the Historian, which a provider that embeds
// one would have too: its updates would go past its own methods.
func historyForUser(h HistoryProvider, userName string) HistoryProvider {
	switch p := h.(type) {
	case *Historian:
		return p.ForUser(userName)
	case UserHistoryProvider:
		if u := p.HistoryForUser(userName); u != nil {
			return u
		}
	}
	return h
}

// UpdateData is [Historian.UpdateData] for the user.
func (h userHistorian) UpdateData(nodeID *ua.NodeID, perform ua.PerformUpdateType, values []*ua.DataValue) *ua.HistoryUpdateResult {
	return h.updateData(nodeID, perform, values, h.userName)
}

// DeleteRawModified is [Historian.DeleteRawModified] for the user.
func (h userHistorian) DeleteRawModified(nodeID *ua.NodeID, isDeleteModified bool, startTime, endTime time.Time) *ua.HistoryUpdateResult {
	return h.deleteRawModified(nodeID, isDeleteModified, startTime, endTime, h.userName)
}

// ensureModStore lazily allocates the per-historian modification log.
func (h *Historian) ensureModStore() {
	if h.modifications == nil {
		h.modifications = make(map[string][]historyModification)
	}
}

// UpdateData implements HistoryDataUpdater.
//
// Semantics, per value (OperationResults, Part 11 §6.9.2.2 to §6.9.2.4):
//   - Insert: Bad_EntryExists when a sample at the SourceTimestamp exists;
//     else insert, Good
//   - Replace: Bad_NoEntryExists when none has it; else replace, Good
//   - Update: replace (Good_EntryReplaced) or insert (Good_EntryInserted)
//
// A full history drops its oldest sample for a new one; a value older than
// all of a full history cannot be stored, Bad_OutOfRange. A value without a
// SourceTimestamp or a Value is Bad_InvalidArgument, as is a
// PerformUpdateType that is none of the three (§6.9.2.1). A value without
// a ServerTimestamp gets the time it was received (Part 4 §7.11.4). What was
// inserted and what was replaced is kept for ReadModified.
func (h *Historian) UpdateData(nodeID *ua.NodeID, perform ua.PerformUpdateType, values []*ua.DataValue) *ua.HistoryUpdateResult {
	return h.updateData(nodeID, perform, values, "")
}

func (h *Historian) updateData(nodeID *ua.NodeID, perform ua.PerformUpdateType, values []*ua.DataValue, user string) *ua.HistoryUpdateResult {
	h.mu.Lock()
	defer h.mu.Unlock()

	nodeKey := nodeID.String()
	nh, ok := h.stores[nodeKey]
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}

	ops := make([]ua.StatusCode, len(values))
	h.ensureModStore()

	for i, dv := range values {
		if dv == nil || dv.Value == nil {
			ops[i] = ua.StatusBadInvalidArgument
			continue
		}
		ts := dv.SourceTimestamp
		if ts.IsZero() {
			ops[i] = ua.StatusBadInvalidArgument
			continue
		}
		idx := findSampleIndex(nh.samples, ts)
		exists := idx >= 0

		switch perform {
		case ua.PerformUpdateTypeInsert:
			if exists {
				ops[i] = ua.StatusBadEntryExists
				continue
			}
			ops[i] = ua.StatusOK
			if !h.insertLocked(nodeKey, nh, dv, user) {
				ops[i] = ua.StatusBadOutOfRange
			}

		case ua.PerformUpdateTypeReplace:
			if !exists {
				ops[i] = ua.StatusBadNoEntryExists
				continue
			}
			h.addModificationLocked(nodeKey, nh.samples[idx], ua.HistoryUpdateTypeReplace, user)
			nh.samples[idx] = receivedValue(dv)
			ops[i] = ua.StatusOK

		case ua.PerformUpdateTypeUpdate:
			switch {
			case exists:
				h.addModificationLocked(nodeKey, nh.samples[idx], ua.HistoryUpdateTypeReplace, user)
				nh.samples[idx] = receivedValue(dv)
				ops[i] = ua.StatusGoodEntryReplaced
			case h.insertLocked(nodeKey, nh, dv, user):
				ops[i] = ua.StatusGoodEntryInserted
			default:
				ops[i] = ua.StatusBadOutOfRange
			}

		default:
			ops[i] = ua.StatusBadInvalidArgument
		}
	}

	return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK, OperationResults: ops}
}

// insertLocked inserts dv into the history nh of node key, and reports whether
// the history can store its time: "If the Time does not fall within range that
// can be stored then the related operationResults entry shall indicate
// Bad_OutOfRange" (Part 11 §6.9.2.2, §6.9.2.4). Caller holds h.mu.
func (h *Historian) insertLocked(key string, nh *nodeHistory, dv *ua.DataValue, user string) bool {
	if len(nh.samples) >= nh.maxSize && !slices.ContainsFunc(nh.samples, func(s *ua.DataValue) bool { return s.SourceTimestamp.Before(dv.SourceTimestamp) }) {
		return false
	}
	dv = receivedValue(dv)
	nh.samples = insertSample(nh.samples, dv)
	trimSamples(nh)
	h.addModificationLocked(key, dv, ua.HistoryUpdateTypeInsert, user)
	return true
}

// receivedValue is the value to store for dv, which a client sent: without a
// ServerTimestamp, with the time the server received it (Part 4 §7.11.4).
func receivedValue(dv *ua.DataValue) *ua.DataValue {
	c := cloneDataValue(dv)
	if c.ServerTimestamp.IsZero() {
		c.ServerTimestamp = time.Now().UTC()
		c.EncodingMask |= ua.DataValueServerTimestamp
	}
	return c
}

// DeleteRawModified implements RawHistoryDeleter. Deleted samples are kept
// for ReadModified: a value "deleted ... after it was stored in the
// historian" is a ModifiedValue (Part 11 §3.1.7). With isDeleteModified it
// "deletes all Modified entries from the history database for the specified
// time domain" (§6.9.5.3), by the SourceTimestamp of their values as
// ReadModified, and no sample.
//
// The range is that of DeleteRawModifiedDetails (Part 11 §6.9.5.1): "Both
// startTime and endTime shall be defined. The startTime shall be less than
// the endTime, and values up to but not including the endTime are
// deleted. It is permissible for startTime = endTime, in which case the
// value at the startTime is deleted." A range without a defined start or
// end time, or that ends before it starts, deletes nothing and is
// Bad_HistoryOperationInvalid (see [checkDeleteRawRange]). A range without
// an entry is Bad_NoData (§6.9.5.2, §6.9.5.3). The end time is excluded as by a raw
// read (ReadRaw), so a delete removes the samples a read of the same range
// returns.
func (h *Historian) DeleteRawModified(nodeID *ua.NodeID, isDeleteModified bool, startTime, endTime time.Time) *ua.HistoryUpdateResult {
	return h.deleteRawModified(nodeID, isDeleteModified, startTime, endTime, "")
}

func (h *Historian) deleteRawModified(nodeID *ua.NodeID, isDeleteModified bool, startTime, endTime time.Time, user string) *ua.HistoryUpdateResult {
	if st := checkDeleteRawRange(startTime, endTime); st != ua.StatusOK {
		return &ua.HistoryUpdateResult{StatusCode: st}
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	nodeKey := nodeID.String()
	nh, ok := h.stores[nodeKey]
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}
	if isDeleteModified {
		mods := h.modifications[nodeKey]
		left := slices.DeleteFunc(mods, func(m historyModification) bool {
			return inRawDeleteRange(startTime, endTime, m.value.SourceTimestamp)
		})
		if len(left) == len(mods) {
			return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadNoData}
		}
		h.modifications[nodeKey] = left
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK}
	}

	h.ensureModStore()
	n := len(nh.samples)
	nh.samples = slices.DeleteFunc(nh.samples, func(s *ua.DataValue) bool {
		if !inRawDeleteRange(startTime, endTime, s.SourceTimestamp) {
			return false
		}
		h.addModificationLocked(nodeKey, s, ua.HistoryUpdateTypeDelete, user)
		return true
	})
	if len(nh.samples) == n {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadNoData}
	}
	return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK}
}

// dateTimeEpoch is the earliest DateTime of OPC UA. A value at or before it
// is not a defined time: the binary encoding writes it as 0, which the
// decoder (ua.Buffer.ReadTime) returns as the zero time.Time, "the earliest
// time that can be represented on the platform", and such a time is an
// invalid value that "should be treated that way by applications" (Part 6
// §5.2.2.5). The JSON and XML decoders return the zero time.Time for
// 1601-01-01T00:00:00Z as well.
var dateTimeEpoch = time.Date(1601, time.January, 1, 0, 0, 0, 0, time.UTC)

// lastDateTime is the latest DateTime (Part 6 §5.2.2.5).
var lastDateTime = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

// checkDeleteRawRange checks the range of DeleteRawModifiedDetails, raw and
// modified deletes alike, before anything is deleted: "Both startTime and
// endTime shall be defined. The startTime shall be less than the endTime"
// (Part 11 §6.9.5.1), with startTime = endTime permitted. Part 11 names no
// StatusCode for a range that breaks this. Bad_HistoryOperationInvalid,
// "The history details parameter is not valid" (Part 4 §7.38.2, Table 179),
// is one of the operation level results of HistoryUpdate (Part 4 §5.11.5.4,
// Table 58); using it for the range is the choice of this implementation.
// Reads keep their open and reverse ranges (§6.5.3).
func checkDeleteRawRange(start, end time.Time) ua.StatusCode {
	if !start.After(dateTimeEpoch) || !end.After(dateTimeEpoch) || start.After(end) {
		return ua.StatusBadHistoryOperationInvalid
	}
	return ua.StatusOK
}

// inRawDeleteRange reports whether a sample at ts is in the range of a raw
// delete from start to end, a range [checkDeleteRawRange] accepts:
// [start, end), or the value at start when they are equal.
func inRawDeleteRange(start, end, ts time.Time) bool {
	if start.Equal(end) {
		return ts.Equal(start)
	}
	return !ts.Before(start) && ts.Before(end)
}

// DeleteAtTime implements AtTimeHistoryDeleter: it "deletes all raw values,
// ModifiedValues, and Annotations in the history database for the specified
// timestamps" (Part 11 §6.9.6.2), and so leaves nothing of them for
// ReadModified. A time with none of these is Bad_NoEntryExists.
func (h *Historian) DeleteAtTime(nodeID *ua.NodeID, reqTimes []time.Time) *ua.HistoryUpdateResult {
	h.mu.Lock()
	defer h.mu.Unlock()

	nodeKey := nodeID.String()
	nh, ok := h.stores[nodeKey]
	if !ok {
		return &ua.HistoryUpdateResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}
	}

	// The times, true once an entry was deleted.
	found := make(map[timeKey]bool, len(reqTimes))
	for _, ts := range reqTimes {
		found[keyOfTime(ts)] = false
	}
	at := func(s *ua.DataValue) bool {
		k := keyOfTime(s.SourceTimestamp)
		_, deleted := found[k]
		if deleted {
			found[k] = true
		}
		return deleted
	}
	if mods := h.modifications[nodeKey]; mods != nil {
		h.modifications[nodeKey] = slices.DeleteFunc(mods, func(m historyModification) bool { return at(m.value) })
	}
	for _, stored := range []*nodeHistory{nh, h.annotations[nodeKey]} {
		if stored != nil {
			stored.samples = slices.DeleteFunc(stored.samples, at)
		}
	}
	ops := make([]ua.StatusCode, len(reqTimes))
	for i, ts := range reqTimes {
		ops[i] = ua.StatusBadNoEntryExists
		if k := keyOfTime(ts); found[k] {
			// A time given again has no entry any more.
			ops[i], found[k] = ua.StatusOK, false
		}
	}
	return &ua.HistoryUpdateResult{StatusCode: ua.StatusOK, OperationResults: ops}
}

// ReadProcessed implements ProcessedHistoryReader: it calculates every
// Aggregate of [aggregate.Functions] over the samples of nodeID (Part 11
// §6.5.4, Part 13 §5.4), AnnotationCount over its Annotations, with the configuration of [Historian.AggregateConfig]
// overridden by aggregateConfiguration. A node without history is
// Bad_HistoryOperationUnsupported; the other results are those of
// [aggregate.Request.Check] and [aggregate.Request.Calculate].
func (h *Historian) ReadProcessed(nodeID *ua.NodeID, startTime, endTime time.Time, processingInterval float64, aggregateType *ua.NodeID, aggregateConfiguration *ua.AggregateConfiguration) (*ua.HistoryReadResult, error) {
	res, _, err := h.ReadProcessedIntervals(nodeID, startTime, endTime, processingInterval, aggregateType, aggregateConfiguration, 0, aggregate.MaxIntervals)
	return res, err
}

// ReadProcessedIntervals implements [ProcessedIntervalReader].
func (h *Historian) ReadProcessedIntervals(nodeID *ua.NodeID, startTime, endTime time.Time, processingInterval float64, aggregateType *ua.NodeID, aggregateConfiguration *ua.AggregateConfiguration, first, count int) (*ua.HistoryReadResult, bool, error) {
	h.mu.Lock()
	nh, ok := h.stores[nodeID.String()]
	if !ok {
		h.mu.Unlock()
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, false, nil
	}
	cfg := h.aggregateConfigLocked(nodeID)
	samples := slices.Clone(nh.samples)
	var annotations []*ua.DataValue
	if isAnnotationCount(aggregateType) {
		annotations = h.annotationsOfLocked(nodeID.String())
	}
	h.mu.Unlock()

	r, st := processedRequest(startTime, endTime, processingInterval, aggregateType, cfg.Override(aggregateConfiguration))
	if st != ua.StatusOK {
		return &ua.HistoryReadResult{StatusCode: st}, false, nil
	}
	res, more := processedResult(r, samples, annotations, first, count)
	return res, more, nil
}

// AggregateFunctions implements [AggregateFunctionLister]: the Historian
// calculates every Aggregate of [aggregate.Functions].
func (h *Historian) AggregateFunctions() []*ua.NodeID { return aggregate.Functions() }

// SetAggregateConfig sets the configuration the Aggregates of nodeID are
// calculated with: its AggregateConfiguration (Part 13 §4.2.1.2) and its
// Stepped Property (Part 11 §5.2.2). Without it a node uses
// [aggregate.DefaultConfig].
func (h *Historian) SetAggregateConfig(nodeID *ua.NodeID, cfg aggregate.Config) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.aggConfig == nil {
		h.aggConfig = make(map[string]aggregate.Config)
	}
	h.aggConfig[nodeID.String()] = cfg
}

// AggregateConfig implements [AggregateConfigProvider]: the configuration
// of [Historian.SetAggregateConfig], or [aggregate.DefaultConfig].
func (h *Historian) AggregateConfig(nodeID *ua.NodeID) aggregate.Config {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.aggregateConfigLocked(nodeID)
}

func (h *Historian) aggregateConfigLocked(nodeID *ua.NodeID) aggregate.Config {
	if cfg, ok := h.aggConfig[nodeID.String()]; ok {
		return cfg
	}
	return aggregate.DefaultConfig()
}

// timeKey is an instant as the key of a map.
type timeKey struct {
	sec  int64
	nsec int
}

func keyOfTime(t time.Time) timeKey { return timeKey{t.Unix(), t.Nanosecond()} }

func findSampleIndex(samples []*ua.DataValue, ts time.Time) int {
	for i, s := range samples {
		if s.SourceTimestamp.Equal(ts) {
			return i
		}
	}
	return -1
}

func insertSample(samples []*ua.DataValue, dv *ua.DataValue) []*ua.DataValue {
	samples = append(samples, dv)
	sort.Slice(samples, func(i, j int) bool {
		return samples[i].SourceTimestamp.Before(samples[j].SourceTimestamp)
	})
	return samples
}

func trimSamples(nh *nodeHistory) {
	if len(nh.samples) > nh.maxSize {
		nh.samples = nh.samples[len(nh.samples)-nh.maxSize:]
	}
}

func cloneDataValue(dv *ua.DataValue) *ua.DataValue {
	if dv == nil {
		return nil
	}
	cp := *dv
	return &cp
}
