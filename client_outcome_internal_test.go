// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/errors"
	"github.com/otfabric/go-opcua/internal/receipt"
	"github.com/otfabric/go-opcua/ua"
)

// requestsRepeatable says for every request of the services of OPC 10000-4
// whether it may be sent again when the server may have carried it out.
var requestsRepeatable = map[string]bool{
	"FindServersRequest":                   true,
	"FindServersOnNetworkRequest":          true,
	"GetEndpointsRequest":                  true,
	"RegisterServerRequest":                true,
	"RegisterServer2Request":               true,
	"CancelRequest":                        true,
	"BrowseRequest":                        true,
	"BrowseNextRequest":                    true,
	"TranslateBrowsePathsToNodeIDsRequest": true,
	"RegisterNodesRequest":                 true,
	"QueryFirstRequest":                    true,
	"QueryNextRequest":                     true,
	"ReadRequest":                          true,
	"HistoryReadRequest":                   true,
	"RepublishRequest":                     true,

	"WriteRequest":                 false,
	"CallRequest":                  false,
	"HistoryUpdateRequest":         false,
	"AddNodesRequest":              false,
	"AddReferencesRequest":         false,
	"DeleteNodesRequest":           false,
	"DeleteReferencesRequest":      false,
	"UnregisterNodesRequest":       false,
	"CreateMonitoredItemsRequest":  false,
	"ModifyMonitoredItemsRequest":  false,
	"SetMonitoringModeRequest":     false,
	"SetTriggeringRequest":         false,
	"DeleteMonitoredItemsRequest":  false,
	"CreateSubscriptionRequest":    false,
	"ModifySubscriptionRequest":    false,
	"SetPublishingModeRequest":     false,
	"PublishRequest":               false,
	"TransferSubscriptionsRequest": false,
	"DeleteSubscriptionsRequest":   false,
	"OpenSecureChannelRequest":     false,
	"CloseSecureChannelRequest":    false,
	"CreateSessionRequest":         false,
	"ActivateSessionRequest":       false,
	"CloseSessionRequest":          false,
}

type unknownRequest struct{ ua.WriteRequest }

// TestRepeatableKnowsEveryRequest: every request type registered in package ua
// is classified, so that a new one is a decision and not a default.
func TestRepeatableKnowsEveryRequest(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	// A message with the encoding id of a service (a UInt16 in namespace 0)
	// and zeros decodes to an empty request.
	msg := make([]byte, 512)
	for id := range 1 << 16 {
		copy(msg, []byte{1, 0, byte(id), byte(id >> 8)})
		_, v, err := ua.DecodeService(msg)
		if errors.Is(err, ua.StatusBadServiceUnsupported) {
			continue
		}
		require.NoError(t, err, "service %d", id)
		req, ok := v.(ua.Request)
		if !ok {
			continue
		}
		name := fmt.Sprintf("%T", req)[len("*ua."):]
		seen[name] = true
		want, known := requestsRepeatable[name]
		require.True(t, known, "%s is not classified: may it be sent again when the server may have carried it out? See repeatable", name)
		require.Equal(t, want, repeatable(req), name)
	}
	require.Len(t, seen, len(requestsRepeatable), "a classified request is not registered")
	require.False(t, repeatable(&unknownRequest{}), "a request the client does not know")
}

// TestAttemptOutcome: what the client knows of a request that failed.
func TestAttemptOutcome(t *testing.T) {
	t.Parallel()
	answer := func(st ua.StatusCode) *ua.ResponseHeader { return &ua.ResponseHeader{ServiceResult: st} }
	for _, tt := range []struct {
		name string
		a    attempt
		err  error
		want outcome
	}{
		{"not sent", attempt{}, io.EOF, notCarriedOut},
		{"no answer", attempt{sent: true}, io.EOF, outcomeUnknown},
		{"timeout", attempt{sent: true}, ua.StatusBadTimeout, outcomeUnknown},
		{"context", attempt{sent: true}, context.Canceled, outcomeUnknown},
		{"answer without header", attempt{sent: true, answered: true}, io.EOF, outcomeUnknown},
		{"session", attempt{sent: true, answered: true, header: answer(ua.StatusBadSessionIDInvalid)}, ua.StatusBadSessionIDInvalid, notCarriedOut},
		{"refused", attempt{sent: true, answered: true, header: answer(ua.StatusBadUserAccessDenied)}, ua.StatusBadUserAccessDenied, notCarriedOut},
		{"operation ended", attempt{sent: true, answered: true, header: answer(ua.StatusBadTimeout)}, ua.StatusBadTimeout, outcomeUnknown},
		{"answer too large", attempt{sent: true, answered: true, header: answer(ua.StatusBadResponseTooLarge)}, ua.StatusBadResponseTooLarge, outcomeUnknown},
		{"internal error", attempt{sent: true, answered: true, header: answer(ua.StatusBadInternalError)}, ua.StatusBadInternalError, outcomeUnknown},
		{"other answer", attempt{sent: true, answered: true, header: answer(ua.StatusOK)}, &InvalidResponseTypeError{}, outcomeUnknown},
		{"handler of the caller", attempt{sent: true, answered: true, header: answer(ua.StatusOK)}, io.ErrShortBuffer, carriedOut},
	} {
		require.Equal(t, tt.want, tt.a.outcome(tt.err), tt.name)
	}
}

// TestAttemptFollow: the options of the request are kept, and a request
// without a function for the response has none.
func TestAttemptFollow(t *testing.T) {
	t.Parallel()
	received := false
	ctx := receipt.With(context.Background(), receipt.Options{Received: func(ua.Response) { received = true }})
	var a attempt
	fctx, h := a.follow(ctx, nil)
	require.Nil(t, h)
	opts := receipt.From(fctx)
	opts.Notify(&ua.WriteResponse{})
	require.True(t, received)
	require.False(t, a.sent)
	opts.MarkSent()
	require.True(t, a.sent)
}

func TestUnknownOutcome(t *testing.T) {
	t.Parallel()
	require.NoError(t, unknownOutcome(nil))
	err := unknownOutcome(ua.StatusBadTimeout)
	require.ErrorIs(t, err, ua.StatusBadTimeout)
	require.ErrorIs(t, err, errors.ErrOutcomeUnknown)
	var st ua.StatusCode
	require.ErrorAs(t, err, &st)
	require.Equal(t, ua.StatusBadTimeout, st)
	require.Same(t, err, unknownOutcome(err), "once")
	require.Equal(t, ua.StatusBadTimeout, errors.Unwrap(err), "the error it was before")
	require.EqualError(t, err, ua.StatusBadTimeout.Error()+": "+errors.ErrOutcomeUnknown.Error())
}
