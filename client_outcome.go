// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"slices"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/ua"
)

// repeatable reports whether a request may be sent again although the server
// may have carried it out already. Every other request changes something:
//
//   - Write, Call, HistoryUpdate and the NodeManagement services change what
//     the server stands for. A Method that ran twice has two effects, a value
//     written again covers one another client wrote in between, and a node
//     added or deleted again is answered with an error for what succeeded.
//   - The services of MonitoredItems, Subscriptions and Sessions create
//     something each time, or name what they act on with ids of the server.
//     After a loss of the connection these may be those of something else: a
//     server that restarted counts from the start again, and the client
//     recreates its subscriptions there.
//
// A request type that is not known here is not repeatable.
func repeatable(req ua.Request) bool {
	switch req.(type) {
	case *ua.FindServersRequest,
		*ua.FindServersOnNetworkRequest,
		*ua.GetEndpointsRequest,
		// A server registers itself again at an interval anyway.
		*ua.RegisterServerRequest,
		*ua.RegisterServer2Request,
		// It ends requests by a handle that no other request has.
		*ua.CancelRequest,
		*ua.BrowseRequest,
		*ua.BrowseNextRequest,
		*ua.TranslateBrowsePathsToNodeIDsRequest,
		// The aliases of the answer that was lost go with the session.
		*ua.RegisterNodesRequest,
		*ua.QueryFirstRequest,
		*ua.QueryNextRequest,
		*ua.ReadRequest,
		*ua.HistoryReadRequest,
		// The message stays in the server until it is acknowledged.
		*ua.RepublishRequest:
		return true

	case *ua.WriteRequest,
		*ua.CallRequest,
		*ua.HistoryUpdateRequest,
		*ua.AddNodesRequest,
		*ua.AddReferencesRequest,
		*ua.DeleteNodesRequest,
		*ua.DeleteReferencesRequest,
		*ua.UnregisterNodesRequest,
		*ua.CreateMonitoredItemsRequest,
		*ua.ModifyMonitoredItemsRequest,
		*ua.SetMonitoringModeRequest,
		*ua.SetTriggeringRequest,
		*ua.DeleteMonitoredItemsRequest,
		*ua.CreateSubscriptionRequest,
		*ua.ModifySubscriptionRequest,
		*ua.SetPublishingModeRequest,
		*ua.PublishRequest,
		*ua.TransferSubscriptionsRequest,
		*ua.DeleteSubscriptionsRequest,
		*ua.OpenSecureChannelRequest,
		*ua.CloseSecureChannelRequest,
		*ua.CreateSessionRequest,
		*ua.ActivateSessionRequest,
		*ua.CloseSessionRequest:
		return false
	}
	return false
}

// refusedStatuses are the ServiceResults (OPC 10000-4 §7.38.2, and those of
// the services themselves) with which a server refuses a whole request before
// it carries out any of its operations. Others do not say that: Bad_Timeout
// ends an operation under way (timeoutHint, §7.32), Bad_ResponseTooLarge and
// Bad_EncodingError are about the answer to one that is done.
var refusedStatuses = []ua.StatusCode{
	ua.StatusBadSessionIDInvalid,
	ua.StatusBadSessionNotActivated,
	ua.StatusBadSecureChannelIDInvalid,
	ua.StatusBadServiceUnsupported,
	ua.StatusBadNotSupported,
	ua.StatusBadNotImplemented,
	ua.StatusBadServerHalted,
	ua.StatusBadServerTooBusy,
	ua.StatusBadTCPServerTooBusy,
	ua.StatusBadTooManyOperations,
	ua.StatusBadNothingToDo,
	ua.StatusBadUserAccessDenied,
	ua.StatusBadIdentityTokenRejected,
	ua.StatusBadSecurityModeInsufficient,
	ua.StatusBadSecurityPolicyRejected,
	ua.StatusBadRequestHeaderInvalid,
	ua.StatusBadRequestTooLarge,
	ua.StatusBadInvalidTimestamp,
	ua.StatusBadTimestampsToReturnInvalid,
	ua.StatusBadSubscriptionIDInvalid,
	ua.StatusBadMonitoredItemIDInvalid,
	ua.StatusBadTooManySubscriptions,
	ua.StatusBadInsufficientClientProfile,
}

// outcome is what the client knows of what the server did with a request
// that failed.
type outcome int

const (
	notCarriedOut  outcome = iota // the server did nothing
	outcomeUnknown                // the server may have carried it out
	carriedOut                    // the server answered that it did
)

// attempt follows one sending of a request that is not repeatable.
type attempt struct {
	sent     bool               // the server may have the request
	answered bool               // the server answered it
	header   *ua.ResponseHeader // of the answer
}

// follow returns ctx and h for the sending a follows.
func (a *attempt) follow(ctx context.Context, h func(ua.Response) error) (context.Context, func(ua.Response) error) {
	opts := receipt.From(ctx)
	opts.Sent = func() { a.sent = true }
	ctx = receipt.With(ctx, opts)
	if h == nil {
		return ctx, nil
	}
	return ctx, func(r ua.Response) error {
		a.answered, a.header = true, r.Header()
		return h(r)
	}
}

// outcome returns the outcome of the request, which failed with err.
func (a *attempt) outcome(err error) outcome {
	switch {
	case !a.sent:
		return notCarriedOut
	case !a.answered || a.header == nil || errors.Is(err, errors.ErrInvalidResponseType):
		return outcomeUnknown
	case a.header.ServiceResult&ua.StatusBad == 0:
		// err is that of the function which got the response.
		return carriedOut
	case slices.Contains(refusedStatuses, a.header.ServiceResult):
		return notCarriedOut
	}
	return outcomeUnknown
}

// unknownOutcome returns err, of a request that is not repeatable, as the
// application gets it when the server may have carried out the request.
func unknownOutcome(err error) error {
	if err == nil || errors.Is(err, errors.ErrOutcomeUnknown) {
		return err
	}
	return &outcomeError{err}
}

// outcomeError is the error of a request whose outcome is unknown. It wraps the
// error alone, so that an application that walks the chain with errors.Unwrap
// finds what it found before.
type outcomeError struct{ err error }

func (e *outcomeError) Error() string { return e.err.Error() + ": " + errors.ErrOutcomeUnknown.Error() }

func (e *outcomeError) Unwrap() error { return e.err }

func (e *outcomeError) Is(target error) bool { return target == errors.ErrOutcomeUnknown }
