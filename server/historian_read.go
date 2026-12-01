// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
	"encoding/hex"
	"slices"
	"sort"
	"time"

	"github.com/otfabric/go-opcua/server/aggregate"
	"github.com/otfabric/go-opcua/ua"
)

// ReadRaw implements [HistoryProvider]: the samples of nodeID in the time
// domain of startTime, endTime and numValues (Part 11 §6.5.3.2), "at least
// two of these shall be specified":
//   - startTime before endTime: the samples from startTime up to but not
//     including endTime, the earliest first;
//   - startTime after endTime, or no startTime: "the data will be returned
//     in reverse order, with later data coming first", from startTime (or
//     endTime) down to but not including endTime;
//   - startTime equal to endTime: the sample of that time.
//
// At most numValues of them (0: no limit) are returned, with a continuation
// point when there are more. With returnBounds the Bounding Values at both
// ends of the time domain are returned too and count for numValues, as in
// the examples of §4.6 (Table 1); one that is not found is a null value with
// the status Bad_BoundNotFound. Without values the result is Good_NoData.
//
// "For cases where there are multiple values for a given timestamp ... the
// Server shall return the most recent value", with the Extra Data bit. A
// sample with a modification (§3.1.7) or an Annotation at its SourceTimestamp
// has that bit too (Part 4 §7.38.1, Table 177): Part 11 §5.1.2 has a client find the times of the
// Annotations of a node in the values of a raw read of the node that carry
// the ExtraData flag.
func (h *Historian) ReadRaw(nodeID *ua.NodeID, startTime, endTime time.Time, numValues uint32, returnBounds bool, continuationPoint []byte) (*ua.HistoryReadResult, error) {
	return h.readRaw(nodeID, false, startTime, endTime, numValues, returnBounds, continuationPoint)
}

// readRaw reads the samples of nodeID, or its Annotations.
func (h *Historian) readRaw(nodeID *ua.NodeID, annotations bool, startTime, endTime time.Time, numValues uint32, returnBounds bool, continuationPoint []byte) (*ua.HistoryReadResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	cont := &historyContinuation{
		nodeKey: nodeID.String(), annotations: annotations,
		startTime: startTime, endTime: endTime, numValues: numValues, bounds: returnBounds,
	}
	if len(continuationPoint) > 0 {
		if cont = h.takeContinuationLocked(continuationPoint, cont); cont == nil {
			return &ua.HistoryReadResult{StatusCode: ua.StatusBadContinuationPointInvalid}, nil
		}
	}
	nh, ok := h.stores[cont.nodeKey]
	if !ok {
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
	}
	if annotations {
		if nh = h.annotations[cont.nodeKey]; nh == nil {
			nh = &nodeHistory{}
		}
	}

	r := newEventRange(cont.startTime, cont.endTime)
	bound0, data, bound1 := rawDomain(samplesInOrder(nh.samples, r.reverse), r, cont.bounds)
	// The values the read has not returned yet, the bounding value at the
	// start only with the first page.
	var out []*ua.DataValue
	first := len(continuationPoint) == 0
	if first && bound0 != nil {
		out = append(out, bound0)
	}
	skip := 0
	if cont.begun {
		skip = sort.Search(len(data), func(i int) bool { return r.before(cont.lastTime, data[i].SourceTimestamp) })
	}
	out = append(out, data[skip:]...)
	if bound1 != nil {
		out = append(out, bound1)
	}

	var cp []byte
	if n := intOfUint32(cont.numValues); n > 0 && n < len(out) {
		// The bounding value at the end is among the values left.
		out = out[:n]
		next := *cont
		if !first || bound0 == nil || n > 1 {
			next.begun, next.lastTime = true, out[n-1].SourceTimestamp
		}
		cp = h.storeContinuationLocked(&next)
	}
	var extra map[int64]bool
	if !annotations {
		extra = h.extraTimes(cont.nodeKey)
	}
	values := make([]*ua.DataValue, len(out))
	for i, dv := range out {
		values[i] = withExtraData(extra, dv)
	}
	res := &ua.HistoryReadResult{
		StatusCode:        ua.StatusOK,
		ContinuationPoint: cp,
		HistoryData:       ua.NewExtensionObject(&ua.HistoryData{DataValues: values}),
	}
	if len(values) == 0 {
		res.StatusCode = ua.StatusGoodNoData
	}
	return res, nil
}

// takeContinuationLocked removes the continuation point cp and returns its
// read; nil when it is not one of the node and kind of want. Caller holds
// h.mu.
func (h *Historian) takeContinuationLocked(cp []byte, want *historyContinuation) *historyContinuation {
	key := hex.EncodeToString(cp)
	cont := h.continuations[key]
	if cont == nil || cont.nodeKey != want.nodeKey || cont.annotations != want.annotations || cont.modified != want.modified {
		return nil
	}
	delete(h.continuations, key)
	return cont
}

// storeContinuationLocked stores the rest of a read and returns its
// continuation point. Caller holds h.mu.
func (h *Historian) storeContinuationLocked(cont *historyContinuation) []byte {
	cp := generateContinuationPoint()
	h.continuations[hex.EncodeToString(cp)] = cont
	return cp
}

// samplesInOrder returns the samples in the order of their SourceTimestamps,
// the latest first for a reverse read, and the most recent one of a
// timestamp only.
func samplesInOrder(samples []*ua.DataValue, reverse bool) []*ua.DataValue {
	sorted := slices.Clone(samples)
	slices.SortStableFunc(sorted, func(a, b *ua.DataValue) int { return a.SourceTimestamp.Compare(b.SourceTimestamp) })
	out := sorted[:0]
	for i, dv := range sorted {
		if i > 0 && dv.SourceTimestamp.Equal(out[len(out)-1].SourceTimestamp) {
			dv = cloneDataValue(dv)
			setExtraData(dv)
			out[len(out)-1] = dv
			continue
		}
		out = append(out, dv)
	}
	if reverse {
		slices.Reverse(out)
	}
	return out
}

// setExtraData sets the Extra Data bit of dv (Part 4 §7.38.1, Table 177).
func setExtraData(dv *ua.DataValue) {
	dv.Status |= ua.StatusCodeHistorianExtraData | ua.StatusCodeInfoTypeDataValue
	dv.EncodingMask |= ua.DataValueStatusCode
}

// rawDomain returns the samples of the time domain r, samples being in its
// order, and with bounds the Bounding Values at its start and its end (Part
// 11 §4.6, Table 1): "If a RawData value exists at the start or end point,
// it is considered the bounding value even though it is part of the data
// request" (§3.1.2), so a bounding value that is a value of the domain is
// nil; otherwise it is the nearest sample outside of the domain, or the
// tuple of Bad_BoundNotFound.
func rawDomain(samples []*ua.DataValue, r eventRange, bounds bool) (first *ua.DataValue, data []*ua.DataValue, last *ua.DataValue) {
	i0 := sort.Search(len(samples), func(i int) bool { return r.from.IsZero() || !r.before(samples[i].SourceTimestamp, r.from) })
	i1 := i0
	for i1 < len(samples) && r.in(samples[i1].SourceTimestamp) {
		i1++
	}
	data = samples[i0:i1]
	if !bounds || r.from.IsZero() {
		return nil, data, nil
	}
	if len(data) == 0 || !data[0].SourceTimestamp.Equal(r.from) {
		if first = boundNotFound(r.from); i0 > 0 {
			first = samples[i0-1]
		}
	}
	switch {
	case i1 < len(samples):
		last = samples[i1]
	case !r.to.IsZero():
		last = boundNotFound(r.to)
	default:
		// "In this situation the timestamp for LAST will be equal to the
		// previous timestamp returned plus one second" (note a), for
		// FIRST minus one second (note b).
		prev := first
		if len(data) > 0 {
			prev = data[len(data)-1]
		}
		step := time.Second
		if r.reverse {
			step = -step
		}
		last = boundNotFound(prev.SourceTimestamp.Add(step))
	}
	return first, data, last
}

// boundNotFound is the Bounding Value at t that was not found: "the
// corresponding StatusCode entry will be set to Bad_BoundNotFound, a
// timestamp equal to the start or end time as appropriate, and a value of
// null" (Part 11 §6.5.3.2).
func boundNotFound(t time.Time) *ua.DataValue {
	return &ua.DataValue{
		EncodingMask:    ua.DataValueStatusCode | ua.DataValueSourceTimestamp,
		Status:          ua.StatusBadBoundNotFound,
		SourceTimestamp: t,
	}
}

// ReadModified implements [ModifiedHistoryReader]: the modifications of the
// time domain of startTime, endTime and numValues, as ReadRaw reads the
// samples, at most numValues of them with a continuation point when there
// are more (Part 11 §6.5.3.3). Those of the same timestamp come "from the
// most recent to oldest modification timestamp", in a reverse read the other
// way around. The value of an inserted one is the new value, that of any
// other "the old value that was changed".
func (h *Historian) ReadModified(nodeID *ua.NodeID, startTime, endTime time.Time, numValues uint32, continuationPoint []byte) (*ua.HistoryReadResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	cont := &historyContinuation{nodeKey: nodeID.String(), modified: true, startTime: startTime, endTime: endTime, numValues: numValues}
	if len(continuationPoint) > 0 {
		if cont = h.takeContinuationLocked(continuationPoint, cont); cont == nil {
			return &ua.HistoryReadResult{StatusCode: ua.StatusBadContinuationPointInvalid}, nil
		}
	}
	if _, ok := h.stores[cont.nodeKey]; !ok {
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
	}

	r := newEventRange(cont.startTime, cont.endTime)
	order := func(a, b historyModification) int {
		c := a.value.SourceTimestamp.Compare(b.value.SourceTimestamp)
		if c == 0 {
			c = cmp.Compare(b.seq, a.seq)
		}
		if r.reverse {
			return -c
		}
		return c
	}
	var mods []historyModification
	last := historyModification{seq: cont.lastSeq, value: &ua.DataValue{SourceTimestamp: cont.lastTime}}
	for _, m := range h.modifications[cont.nodeKey].list() {
		if r.in(m.value.SourceTimestamp) && (!cont.begun || order(m, last) > 0) {
			mods = append(mods, m)
		}
	}
	slices.SortFunc(mods, order)

	res := &ua.HistoryReadResult{StatusCode: ua.StatusOK}
	if n := intOfUint32(cont.numValues); n > 0 && n < len(mods) {
		mods = mods[:n]
		next := *cont
		next.begun, next.lastTime, next.lastSeq = true, mods[n-1].value.SourceTimestamp, mods[n-1].seq
		res.ContinuationPoint = h.storeContinuationLocked(&next)
	}
	data := &ua.HistoryModifiedData{}
	for _, m := range mods {
		data.DataValues = append(data.DataValues, cloneDataValue(m.value))
		data.ModificationInfos = append(data.ModificationInfos, &ua.ModificationInfo{
			ModificationTime: m.modificationTime,
			UpdateType:       m.updateType,
			UserName:         m.userName,
		})
	}
	if len(mods) == 0 {
		res.StatusCode = ua.StatusGoodNoData
	}
	res.HistoryData = ua.NewExtensionObject(data)
	return res, nil
}

// addModificationLocked records a modification of a sample of node key for
// ReadModified. As many modifications as samples are kept, the most recent
// ones, and as many bytes of their values (SetMaxBytes): "It is Server dependent whether multiple modifications are kept"
// (Part 11 §6.5.3.3). Caller holds h.mu.
func (h *Historian) addModificationLocked(key string, value *ua.DataValue, typ ua.HistoryUpdateType, user string) {
	h.modSeq++
	log := h.modifications[key]
	if log == nil {
		log = &modificationLog{}
		h.modifications[key] = log
	}
	size := h.stores[key].maxSize
	log.add(historyModification{
		seq: h.modSeq, value: cloneDataValue(value), modificationTime: time.Now().UTC(), updateType: typ, userName: user,
	}, size, h.byteLimitLocked(size))
}

// ReadAtTime implements [AtTimeHistoryReader]: for each time the sample at
// it, or the value interpolated from the samples around it (Part 11
// §6.5.5.2), with the configuration of [Historian.AggregateConfig]; see
// [aggregate.ValuesAt]. A time without a value is Bad_NoData.
func (h *Historian) ReadAtTime(nodeID *ua.NodeID, reqTimes []time.Time, useSimpleBounds bool) (*ua.HistoryReadResult, error) {
	h.mu.Lock()
	nh, ok := h.stores[nodeID.String()]
	if !ok {
		h.mu.Unlock()
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadHistoryOperationUnsupported}, nil
	}
	cfg := h.aggregateConfigLocked(nodeID)
	samples := slices.Clone(nh.samples)
	h.mu.Unlock()
	return &ua.HistoryReadResult{
		StatusCode:  ua.StatusOK,
		HistoryData: ua.NewExtensionObject(&ua.HistoryData{DataValues: aggregate.ValuesAt(samples, reqTimes, cfg, useSimpleBounds)}),
	}, nil
}
