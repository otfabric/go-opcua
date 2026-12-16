// SPDX-License-Identifier: MIT

package server

import (
	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/ua"
)

// boundedValue is f, a value function of the application, as the library
// calls it outside a request: on a goroutine of its own with the deadline of
// appcall, so that code of the server that holds a lock (a Node, the
// sampler, the events) waits for the application at most that long. A call
// that does not return in time, finds no free slot, panics or ends its
// goroutine gives a DataValue with Bad_Timeout or Bad_InternalError.
func boundedValue(f ValueFunc) ValueFunc {
	return func() *ua.DataValue {
		dv, err := appcall.Call(func() (*ua.DataValue, error) { return f(), nil })
		switch err {
		case nil:
			return dv
		case appcall.ErrTimeout, appcall.ErrBusy:
			return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadTimeout}
		default:
			return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadInternalError}
		}
	}
}
