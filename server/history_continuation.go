// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// historyCP is the rest of one operation of a HistoryRead: the point of the
// provider, or for a processed read the server pages itself the first
// interval that is left.
type historyCP struct {
	provider []byte
	interval int
}

// historyCPRegistry binds opaque OPC UA continuation points to sessions.
// Provider tokens remain internal; clients only ever see registry-owned bytes.
// A session holds at most maxHistoryContinuationPoints; see [cpStore]. The
// provider is told about the points that are freed (onRelease).
type historyCPRegistry struct {
	cps *cpStore[historyCP]
}

func newHistoryCPRegistry(onRelease func([]byte)) *historyCPRegistry {
	r := &historyCPRegistry{cps: newCPStore[historyCP]()}
	r.cps.onFree = func(cp historyCP) {
		if len(cp.provider) > 0 && onRelease != nil {
			onRelease(cp.provider)
		}
	}
	return r
}

// historyCPRequest is the use one HistoryRead makes of the continuation
// points of its session.
type historyCPRequest struct {
	*cpRequest[historyCP]
}

func (r *historyCPRegistry) begin(sessionAuth string) historyCPRequest {
	return historyCPRequest{r.cps.begin(sessionAuth, maxHistoryContinuationPoints)}
}

// resume returns the point outer of the session; the zero value for none.
// The point is used up: a new one is issued if needed. Anything but a point
// of the session is BadContinuationPointInvalid.
func (q historyCPRequest) resume(outer []byte) (historyCP, ua.StatusCode) {
	if len(outer) == 0 {
		return historyCP{}, ua.StatusOK
	}
	cp, ok := q.take(outer)
	if !ok {
		return historyCP{}, ua.StatusBadContinuationPointInvalid
	}
	return cp, ua.StatusOK
}

// bind stores the point of the provider, or the interval a processed read
// goes on with, and returns the one for the client; nil without either.
func (q historyCPRequest) bind(providerCP []byte, interval int) []byte {
	if len(providerCP) == 0 && interval == 0 {
		return nil
	}
	// Without byte limits no point is refused.
	tok, _ := q.store(historyCP{provider: append([]byte(nil), providerCP...), interval: interval}, 0)
	return tok
}

// release frees the point outer of the session. Anything but a point of the
// session is left alone and reported as BadContinuationPointInvalid (Part 4
// §5.11.3).
func (r *historyCPRegistry) release(sessionAuth string, outer []byte) ua.StatusCode {
	q := r.begin(sessionAuth)
	cp, st := q.resume(outer)
	r.cps.free([]historyCP{cp})
	return st
}

// releaseSession frees the points of the session.
func (r *historyCPRegistry) releaseSession(sessionAuth string) { r.cps.releaseSession(sessionAuth) }
