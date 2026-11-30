// SPDX-License-Identifier: MIT

// Package reqhandle carries the requestHandle an application chose for its
// requests (OPC 10000-4 §7.32) from the client to the secure channel (package
// uasc).
package reqhandle

import (
	"context"
	"sync/atomic"
)

// application is the bit the handles New returns have and the ones the secure
// channel assigns by itself do not: Cancel cancels "All outstanding requests
// with the matching requestHandle" (OPC 10000-4 §5.7.5.2).
const application = 1 << 31

var last atomic.Uint32

// New returns a handle no other request has.
func New() uint32 { return last.Add(1) | application }

type key struct{}

// With returns ctx with the handle of the requests sent with it; 0 is none.
func With(ctx context.Context, handle uint32) context.Context {
	return context.WithValue(ctx, key{}, handle)
}

// From returns the handle of the requests sent with ctx, 0 for none.
func From(ctx context.Context) uint32 {
	h, _ := ctx.Value(key{}).(uint32)
	return h
}

// Without returns ctx without a handle, for a request the client sends on
// behalf of another one.
func Without(ctx context.Context) context.Context {
	if From(ctx) == 0 {
		return ctx
	}
	return With(ctx, 0)
}

// Of returns the handle of the request requestID sent with ctx.
func Of(ctx context.Context, requestID uint32) uint32 {
	if h := From(ctx); h != 0 {
		return h
	}
	return requestID &^ application
}
