// SPDX-License-Identifier: MIT

// Package receipt lets the client say, for one request, how the secure
// channel (package uasc) treats its response.
package receipt

import (
	"context"

	"github.com/otfabric/go-opcua/ua"
)

// Options are the options of a request. The zero value has none.
type Options struct {
	// Received is called with a Good response of the request, before the
	// goroutine that sent the request gets it. On a secure conversation the
	// secure channel calls it while it receives: the calls come one at a
	// time, in the order the responses were received, which the goroutines
	// waiting for them do not keep. It must not block, nor send a request.
	// On a transport without a secure conversation (opc.https, UA JSON on a
	// WebSocket) every response has a connection of its own and the calls
	// are concurrent.
	Received func(ua.Response)

	// CallerFault reports whether a service fault with the status is the
	// caller's business only: the fault is returned for the request, and is
	// not reported to the connection monitor as one that needs a recovery.
	CallerFault func(ua.StatusCode) bool

	// Sent is called once the whole request may have reached the server: from
	// then on the server may carry it out, whatever the client gets to know.
	// It is called before the request returns, on the goroutine that sends
	// it, and not at all for a request that certainly did not leave the
	// client in full.
	Sent func()
}

type key struct{}

// With returns ctx with the options of the requests sent with it.
func With(ctx context.Context, o Options) context.Context {
	return context.WithValue(ctx, key{}, o)
}

// From returns the options of the requests sent with ctx.
func From(ctx context.Context) Options {
	o, _ := ctx.Value(key{}).(Options)
	return o
}

// Notify calls Received, if there is one, with res.
func (o Options) Notify(res ua.Response) {
	if o.Received != nil {
		o.Received(res)
	}
}

// MarkSent calls Sent, if there is one.
func (o Options) MarkSent() {
	if o.Sent != nil {
		o.Sent()
	}
}

// Keeps reports whether a service fault, whose status is err, stays with the
// caller.
func (o Options) Keeps(err error) bool {
	status, ok := err.(ua.StatusCode)
	return ok && o.CallerFault != nil && o.CallerFault(status)
}
