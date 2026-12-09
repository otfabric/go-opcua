// SPDX-License-Identifier: MIT

package opcua

import (
	"context"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/reqhandle"
	"github.com/otfabric/go-opcua/internal/stats"
	"github.com/otfabric/go-opcua/ua"
)

// WithRequestHandle returns a context whose requests have a requestHandle of
// their own, and that handle: "This Client defined handle can be used to
// cancel the request" (OPC 10000-4 §7.32), see [Client.Cancel]. No other
// request of the process has it. Every request sent with the context, or one
// made from it, has the same handle; make a context for each group of
// requests to cancel together.
//
// Over wss-uajson the RequestHandle is what matches a response to its
// request, so the requests of one handle are sent one after the other there,
// and Cancel reaches the one the server has.
func WithRequestHandle(ctx context.Context) (context.Context, uint32) {
	h := reqhandle.New()
	return reqhandle.With(ctx, h), h
}

// Cancel asks the server to cancel the outstanding requests of the session
// with the handle requestHandle (OPC 10000-4 §5.7.5), from
// [WithRequestHandle], and returns how many it cancelled. A request that is
// cancelled fails with ua.StatusBadRequestCancelledByClient, for which the
// client does not retry it ([RetryPolicy]). A request the server has answered
// already, or that it has not received, is not cancelled, and a server need
// not be able to cancel every request: a count of 0 is no error.
//
// The end of the context of a request is something else: it ends the wait
// for the response, and the server goes on. To cancel a request whose context
// may end, call Cancel with another context.
func (c *Client) Cancel(ctx context.Context, requestHandle uint32) (cancelCount uint32, err error) {
	stats.Client().Add("Cancel", 1)
	res, err := send[ua.CancelResponse](reqhandle.Without(ctx), c, &ua.CancelRequest{RequestHandle: requestHandle})
	if err != nil {
		return 0, err
	}
	return res.CancelCount, nil
}

// wasCancelled reports whether err is the answer to a request, sent with ctx,
// that the application has cancelled.
func wasCancelled(ctx context.Context, err error) bool {
	return reqhandle.From(ctx) != 0 && errors.Is(err, ua.StatusBadRequestCancelledByClient)
}
