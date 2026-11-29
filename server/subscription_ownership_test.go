// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// activatedSession returns an activated session of srv and a request header
// carrying its token.
func activatedSession(t *testing.T, srv *Server) (*session, *ua.RequestHeader) {
	t.Helper()
	sess := srv.sb.NewSession()
	sess.activated.Store(true)
	return sess, &ua.RequestHeader{RequestHandle: 7, AuthenticationToken: sess.AuthTokenID}
}

func TestRepublishAndAckOnlyOwnSubscriptions(t *testing.T) {
	srv := newTestServer()
	svc, sub, _ := newTestSubscription(srv)
	other, otherHdr := activatedSession(t, srv)

	sub.storeSentMessage(&ua.NotificationMessage{SequenceNumber: 3, PublishTime: time.Now()}, nil)

	resp, err := svc.Republish(context.Background(), nil, &ua.RepublishRequest{
		RequestHeader: otherHdr, SubscriptionID: sub.ID, RetransmitSequenceNumber: 3}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadSubscriptionIDInvalid, resp.(*ua.RepublishResponse).ResponseHeader.ServiceResult)
	require.Nil(t, resp.(*ua.RepublishResponse).NotificationMessage)

	res := svc.ackPublishAcknowledgements(other, []*ua.SubscriptionAcknowledgement{{SubscriptionID: sub.ID, SequenceNumber: 3}})
	require.Equal(t, []ua.StatusCode{ua.StatusBadSubscriptionIDInvalid}, res)
	require.True(t, sub.retransmittable(3), "another session cannot acknowledge the message")

	res = svc.ackPublishAcknowledgements(nil, []*ua.SubscriptionAcknowledgement{{SubscriptionID: sub.ID, SequenceNumber: 3}})
	require.Equal(t, []ua.StatusCode{ua.StatusBadSubscriptionIDInvalid}, res)

	res = svc.ackPublishAcknowledgements(sub.Session, []*ua.SubscriptionAcknowledgement{{SubscriptionID: sub.ID, SequenceNumber: 3}})
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, res)
}

// "The Subscription id is not known or is not valid in the context of the
// Session" is Bad_SubscriptionIdInvalid (Part 4 Table 178), the only code of
// Tables 85, 88 and 99 for it.
func TestSubscriptionOfAnotherSession(t *testing.T) {
	srv := newTestServer()
	svc, sub, hdr := newTestSubscription(srv)
	_, otherHdr := activatedSession(t, srv)
	ctx := context.Background()

	resp, err := svc.ModifySubscription(ctx, nil, &ua.ModifySubscriptionRequest{RequestHeader: otherHdr, SubscriptionID: sub.ID}, 1)
	require.NoError(t, err)
	require.Equal(t, ua.StatusBadSubscriptionIDInvalid, resp.(*ua.ModifySubscriptionResponse).ResponseHeader.ServiceResult)

	ids := []uint32{sub.ID, 99}
	both := []ua.StatusCode{ua.StatusBadSubscriptionIDInvalid, ua.StatusBadSubscriptionIDInvalid}
	resp, err = svc.SetPublishingMode(ctx, nil, &ua.SetPublishingModeRequest{RequestHeader: otherHdr, SubscriptionIDs: ids}, 1)
	require.NoError(t, err)
	require.Equal(t, both, resp.(*ua.SetPublishingModeResponse).Results)
	resp, err = svc.DeleteSubscriptions(ctx, nil, &ua.DeleteSubscriptionsRequest{RequestHeader: otherHdr, SubscriptionIDs: ids}, 1)
	require.NoError(t, err)
	require.Equal(t, both, resp.(*ua.DeleteSubscriptionsResponse).Results)

	// It is still there for its own.
	resp, err = svc.SetPublishingMode(ctx, nil, &ua.SetPublishingModeRequest{RequestHeader: hdr, SubscriptionIDs: ids}, 1)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusOK, ua.StatusBadSubscriptionIDInvalid}, resp.(*ua.SetPublishingModeResponse).Results)
}
