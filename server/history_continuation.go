// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/ua"
)

// historyCPRegistry binds opaque OPC UA continuation points to sessions.
// Provider tokens remain internal; clients only ever see registry-owned bytes.
// A session holds at most maxHistoryContinuationPoints; see [cpStore]. The
// provider is told about the points that are freed (onRelease).
type historyCPRegistry struct {
	cps *cpStore[[]byte]
}

func newHistoryCPRegistry(onRelease func([]byte)) *historyCPRegistry {
	r := &historyCPRegistry{cps: newCPStore[[]byte]()}
	r.cps.onFree = onRelease
	return r
}

// historyCPRequest is the use one HistoryRead makes of the continuation
// points of its session.
type historyCPRequest struct {
	*cpRequest[[]byte]
}

func (r *historyCPRegistry) begin(sessionAuth string) historyCPRequest {
	return historyCPRequest{r.cps.begin(sessionAuth, maxHistoryContinuationPoints)}
}

// resume returns the provider's point of the point outer of the session; nil
// for none. The point is used up: the provider issues a new one if needed.
// Anything but a point of the session is BadContinuationPointInvalid.
func (q historyCPRequest) resume(outer []byte) ([]byte, ua.StatusCode) {
	if len(outer) == 0 {
		return nil, ua.StatusOK
	}
	cp, ok := q.take(outer)
	if !ok {
		return nil, ua.StatusBadContinuationPointInvalid
	}
	return cp, ua.StatusOK
}

// bind stores the point of the provider and returns the one for the client.
func (q historyCPRequest) bind(providerCP []byte) []byte {
	if len(providerCP) == 0 {
		return nil
	}
	return q.store(append([]byte(nil), providerCP...))
}

// release frees the point outer of the session. Anything but a point of the
// session is left alone and reported as BadContinuationPointInvalid (Part 4
// §5.11.3).
func (r *historyCPRegistry) release(sessionAuth string, outer []byte) ua.StatusCode {
	q := r.begin(sessionAuth)
	cp, st := q.resume(outer)
	if len(cp) > 0 {
		r.cps.free([][]byte{cp})
	}
	return st
}

// releaseSession frees the points of the session.
func (r *historyCPRegistry) releaseSession(sessionAuth string) { r.cps.releaseSession(sessionAuth) }
