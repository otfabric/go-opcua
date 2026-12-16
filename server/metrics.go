// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"strings"
	"time"
)

// ServerMetrics receives callbacks for server-side OPC-UA service calls.
// All methods are called synchronously; implementations must be non-blocking
// (e.g. increment an atomic counter, send on a buffered channel). They are
// called without a lock of the server, for different requests concurrently:
// an implementation must be safe for concurrent use.
//
// The calls change no outcome. A method that panics is recovered and logged.
// One that ends the goroutine (runtime.Goexit) is logged; after the handler
// returned the request is answered and audited as handled, in OnRequest it
// fails with Bad_InternalError, as a panicking handler does.
//
// Attach an implementation via [WithMetrics].
type ServerMetrics interface {
	// OnRequest is called before invoking the service handler.
	// The service parameter is the OPC-UA service name (e.g. "Read", "Write",
	// "Browse", "Call", "CreateSubscription").
	OnRequest(service string)

	// OnResponse is called after the handler returned without error and the
	// request was audited, before the response is queued for sending: it
	// tells that the response was prepared, not that it reached the client.
	// The response of a request answered later (Publish, or a Write that a
	// [ValueWriter] takes) is sent after OnResponse. duration is the time from
	// OnRequest until then.
	OnResponse(service string, duration time.Duration)

	// OnError is called when the handler returned an error, at the same
	// stage as OnResponse; the client is answered with a ServiceFault.
	OnError(service string, duration time.Duration, err error)
}

// WithMetrics sets a metrics callback handler for the server.
// The methods of ServerMetrics are called in order on a goroutine of the
// server, after the fact, not by the request: a call that blocks holds back
// the later calls only, which are dropped when too many wait
// ([Server.MetricsDropped]). If m also implements [ResourceMetrics], it is told
// about every limit the server reaches, after the fact and on a goroutine of
// its own (see [Server.ResourceUsage]).
func WithMetrics(m ServerMetrics) Option {
	return func(s *serverConfig) error {
		s.metrics = m
		return nil
	}
}

// serviceName extracts a human-readable service name from a request type.
// For example, *ua.ReadRequest becomes "Read".
func serviceName(req any) string {
	s := fmt.Sprintf("%T", req)
	if i := strings.LastIndex(s, "."); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, "Request")
	return s
}
