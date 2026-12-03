// SPDX-License-Identifier: MIT

package opcua

import (
	"fmt"
	"strings"
	"time"
)

// ClientMetrics receives callbacks for client-side OPC-UA service calls.
// All methods are called synchronously; implementations must be non-blocking
// (e.g. increment an atomic counter, send on a buffered channel).
//
// They are called on the goroutine that sends the request: the caller's, or
// one of the client (the connection monitor, the publish loop, the session
// keep-alive). A panic is recovered and logged and does not change the
// result of the request. A method that ends its goroutine (runtime.Goexit)
// ends the request; a goroutine of the client is started again, the
// connection monitor closes the connection (see [WithConnStateHandler]).
//
// Attach an implementation via [WithMetrics].
type ClientMetrics interface {
	// OnRequest is called before the request is sent to the server.
	// The service parameter is the OPC-UA service name (e.g. "Read", "Write",
	// "Browse", "Call", "CreateSubscription").
	OnRequest(service string)

	// OnResponse is called after a successful round-trip.
	OnResponse(service string, duration time.Duration)

	// OnError is called when a request fails with a non-timeout error.
	OnError(service string, duration time.Duration, err error)

	// OnTimeout is called when a request fails due to a timeout.
	OnTimeout(service string, duration time.Duration)
}

// serviceName extracts a human-readable service name from a request type.
// For example, *ua.ReadRequest becomes "Read" and *ua.CreateSubscriptionRequest
// becomes "CreateSubscription".
func serviceName(req any) string {
	s := fmt.Sprintf("%T", req)
	// Strip package prefix (e.g. "*ua.")
	if i := strings.LastIndex(s, "."); i >= 0 {
		s = s[i+1:]
	}
	// Strip "Request" suffix
	s = strings.TrimSuffix(s, "Request")
	return s
}
