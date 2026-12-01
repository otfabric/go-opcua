// SPDX-License-Identifier: MIT

package server

import (
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// A HistoryRead at times (ReadAtTimeDetails, ReadAnnotationDataDetails) has one
// value for each time of the request. "A Server shall not return more than this
// number of results but it can return fewer results. The Server allocates a
// ContinuationPoint if there are more results to return" (Part 11 §6.3).
const (
	// maxHistoryTimes is for how many times one response has a value of a
	// node; the others follow with a continuation point.
	maxHistoryTimes = maxProcessedIntervals
	// maxHistoryTimesBytes is how many bytes these values have on the wire,
	// but for the last one.
	maxHistoryTimesBytes = 1 << 20
	// maxRequestTimes, maxRequestTimesBytes and maxRequestEventFields bound
	// the results of all nodes of a request: each node has an equal share,
	// and at least one result.
	maxRequestTimes       = 1 << 17
	maxRequestTimesBytes  = 16 << 20
	maxRequestEventFields = 1 << 20
)

// nodeShare is the part of perRequest that each of the nodes of a request has,
// at most perNode and at least 1.
func nodeShare(perNode, perRequest, nodes int) int {
	return max(1, min(perNode, perRequest/max(nodes, 1)))
}

// readTimes reads the values at times from first on, as many as one response
// has for one of nodes nodes; next is the time that the read goes on with, 0 for none.
func readTimes(times []time.Time, first, nodes int, read func([]time.Time) (*ua.HistoryReadResult, error)) (res *ua.HistoryReadResult, next int, err error) {
	if first > 0 && first >= len(times) {
		// The point of another read.
		return &ua.HistoryReadResult{StatusCode: ua.StatusBadContinuationPointInvalid}, 0, nil
	}
	page := times[first:]
	page = page[:min(len(page), nodeShare(maxHistoryTimes, maxRequestTimes, nodes))]
	res, err = read(page)
	if err != nil || res == nil || isBad(res.StatusCode) {
		return res, 0, err
	}
	n := len(page)
	if values := historyDataValues(res); len(values) == n {
		if n = fittingValues(values, nodeShare(maxHistoryTimesBytes, maxRequestTimesBytes, nodes)); n < len(values) {
			cp := *res
			cp.HistoryData = ua.NewExtensionObject(&ua.HistoryData{DataValues: values[:n]})
			res = &cp
		}
	}
	if first+n < len(times) {
		next = first + n
	}
	return res, next, nil
}

// fittingValues returns how many of values have limit bytes on the wire, the
// last one aside.
func fittingValues(values []*ua.DataValue, limit int) int {
	sizes := map[*ua.Variant]int{}
	left := limit
	for i, dv := range values {
		if left <= 0 {
			return i
		}
		if dv == nil || dv.Value == nil {
			continue
		}
		size, ok := sizes[dv.Value]
		if !ok {
			// What does not encode fails with the response.
			b, _ := dv.Value.Encode()
			size = len(b)
			sizes[dv.Value] = size
		}
		left -= size
	}
	return len(values)
}
