// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"fmt"

	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/ua"
)

// valueCalls are the calls of value functions of the application that may
// run at a time in the process, late ones included: a pool of their own, so
// that value functions that do not return never take the slots of codec
// code (appcall.Call), nor codec code theirs. A call beyond them is
// Bad_Timeout at once.
var valueCalls = appcall.NewPool(maxValueCalls)

// maxValueCalls is the size of valueCalls.
const maxValueCalls = 256

// boundedValue is f, a value function of the application of n, as the
// library calls it outside a request: on a goroutine of its own with the
// deadline of appcall, so that code of the server that holds a lock (a Node,
// the sampler, the events) waits for the application at most that long. A
// call that does not return in time or finds no free slot gives a DataValue
// with Bad_Timeout, one that panics or ends its goroutine Bad_InternalError;
// a panic is logged with its stack by the server of n.
func boundedValue(n *Node, f ValueFunc) ValueFunc {
	return func() *ua.DataValue {
		dv, err := appcall.CallIn(valueCalls, func() (*ua.DataValue, error) { return f(), nil })
		var p *appcall.PanicError
		switch {
		case err == nil:
			return dv
		case errors.Is(err, appcall.ErrTimeout), errors.Is(err, appcall.ErrBusy):
			return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadTimeout}
		case errors.As(err, &p):
			if l := n.logger.Load(); l != nil {
				l.Error("recovered from panic while calling a value function", "panic", fmt.Sprint(p.Value), "stack", string(p.Stack), "node_id", n.ID())
			}
		}
		return &ua.DataValue{EncodingMask: ua.DataValueStatusCode, Status: ua.StatusBadInternalError}
	}
}
