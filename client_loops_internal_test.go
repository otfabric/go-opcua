// SPDX-License-Identifier: MIT

package opcua

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testpki"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
	"github.com/otfabric/go-opcua/uasc"
)

// handlerClient returns a client of a server with the handlers.
func handlerClient(t *testing.T, handlers map[uint16]server.Handler, opts ...Option) *Client {
	t.Helper()
	srv, err := server.New(server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EndPoint("localhost", 0))
	require.NoError(t, err)
	for typeID, h := range handlers {
		srv.RegisterHandler(typeID, h)
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return dynClient(t, fmt.Sprintf("opc.tcp://localhost:%d", srv.Port()), opts...)
}

// TestBrowseEnds: the references of a node are not read for ever. A server
// may return a result without any now and then, and a node may not have more
// than fit in memory.
func TestBrowseEnds(t *testing.T) {
	t.Parallel()
	header := newFakeTypes().header
	page := slices.Repeat([]*ua.ReferenceDescription{uriRef("n", ua.NewExpandedNodeID(ua.NewNumericNodeID(0, 1), "", 0))}, 3)
	client := func(t *testing.T, result func(n int) *ua.BrowseResult) *Client {
		n := 0
		return handlerClient(t, map[uint16]server.Handler{
			id.BrowseRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
				n = 0
				return &ua.BrowseResponse{ResponseHeader: header(r), Results: []*ua.BrowseResult{result(n)}}, nil
			},
			id.BrowseNextRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
				n++
				return &ua.BrowseNextResponse{ResponseHeader: header(r), Results: []*ua.BrowseResult{result(n)}}, nil
			},
		}, SkipNamespaceUpdate())
	}
	ctx := context.Background()
	node := ua.NewNumericNodeID(0, id.ObjectsFolder)

	t.Run("no reference", func(t *testing.T) {
		t.Parallel()
		c := client(t, func(int) *ua.BrowseResult { return &ua.BrowseResult{ContinuationPoint: []byte{1}} })
		_, err := c.Node(node).References(ctx, 0, ua.BrowseDirectionForward, 0, true)
		require.ErrorIs(t, err, ua.StatusBadUnknownResponse)
	})
	t.Run("few references", func(t *testing.T) {
		t.Parallel()
		// As many results without a reference as allowed, twice.
		c := client(t, func(n int) *ua.BrowseResult {
			r := &ua.BrowseResult{ContinuationPoint: []byte{1}}
			if n%(maxEmptyBrowseResults+1) == maxEmptyBrowseResults {
				r.References = page[:1]
			}
			if n == 2*maxEmptyBrowseResults+1 {
				r.ContinuationPoint = nil
			}
			return r
		})
		refs, err := c.Node(node).References(ctx, 0, ua.BrowseDirectionForward, 0, true)
		require.NoError(t, err)
		require.Len(t, refs, 2)
	})
	t.Run("too many references", func(t *testing.T) {
		t.Parallel()
		c := client(t, func(int) *ua.BrowseResult {
			return &ua.BrowseResult{References: page, ContinuationPoint: []byte{1}}
		})
		refs, err := collectReferences(c.Node(node).BrowseAll(ctx, 0, ua.BrowseDirectionForward, 0, true), 10)
		require.ErrorIs(t, err, ua.StatusBadResponseTooLarge)
		require.Len(t, refs, 10)
	})
}

// TestRepublishEnds: a recovery asks for a bounded number of messages, and
// reports that there may be more.
func TestRepublishEnds(t *testing.T) {
	t.Parallel()
	header := newFakeTypes().header
	c := handlerClient(t, map[uint16]server.Handler{
		id.RepublishRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			return &ua.RepublishResponse{ResponseHeader: header(r), NotificationMessage: &ua.NotificationMessage{
				SequenceNumber: r.(*ua.RepublishRequest).RetransmitSequenceNumber,
			}}, nil
		},
	}, SkipNamespaceUpdate())
	res, err := c.sendRepublishRequestsUpTo(context.Background(), 20, withQueue(&Subscription{SubscriptionID: 1, nextSeq: 1, c: c}), nil)
	require.NoError(t, err)
	require.Equal(t, 20, res.republishedCount)
	require.True(t, res.gapDetected)
}

func TestPublishDelay(t *testing.T) {
	t.Parallel()
	require.Zero(t, publishDelay(1))
	require.Zero(t, publishDelay(3))
	require.Equal(t, 10*time.Millisecond, publishDelay(4))
	require.Equal(t, 20*time.Millisecond, publishDelay(5))
	require.Equal(t, 640*time.Millisecond, publishDelay(10))
	require.Equal(t, time.Second, publishDelay(11))
	require.Equal(t, time.Second, publishDelay(1<<31))
}

// TestPublishFaults: a server that answers every Publish request with a fault
// that does not end the publishing is asked less and less often, and at once
// again after an answer.
func TestPublishFaults(t *testing.T) {
	t.Parallel()
	header := newFakeTypes().header
	fault := true
	c := handlerClient(t, map[uint16]server.Handler{
		id.PublishRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			if fault {
				return nil, ua.StatusBadSequenceNumberUnknown
			}
			return &ua.PublishResponse{ResponseHeader: header(r), NotificationMessage: &ua.NotificationMessage{}}, nil
		},
	}, SkipNamespaceUpdate())
	ctx := context.Background()
	for i := range uint32(5) {
		require.NoError(t, c.publish(ctx))
		require.Equal(t, i+1, c.publishFaults.Load())
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, c.delayPublish(stopped), context.Canceled)
	fault = false
	c.subRecoveries.Store(7)
	require.NoError(t, c.publish(ctx))
	require.Zero(t, c.publishFaults.Load())
	require.Zero(t, c.subRecoveries.Load(), "recoveries in a row")
}

// TestPaceSubscriptionRecovery: the recoveries in a row are counted; from the
// fourth on they wait, at least as long as publishDelay says, or until the
// context ends.
func TestPaceSubscriptionRecovery(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	ctx := context.Background()
	for range publishFreeFaults {
		require.True(t, c.paceSubscriptionRecovery(ctx))
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	require.False(t, c.paceSubscriptionRecovery(stopped))
	start := time.Now()
	require.True(t, c.paceSubscriptionRecovery(ctx))
	require.GreaterOrEqual(t, time.Since(start), publishDelay(5))
	require.Equal(t, uint32(5), c.subRecoveries.Load())
}

// TestEndedAgain: a subscription that ends right after it was recreated is
// recreated by the next recovery only.
func TestEndedAgain(t *testing.T) {
	t.Parallel()
	c := newNotifyTestClient(t)
	sub, ch := newNotifyTestSub(7)
	sub.needsRecreate, sub.recreated = true, time.Now()
	c.subs[7] = sub
	c.cfg.sechan.ReconnectInterval = time.Hour
	c.recoverBrokenSubscriptions(context.Background())
	require.Empty(t, ch, "not tried")
	require.Equal(t, uint32(7), sub.ID())

	sub.recreated = time.Now().Add(-2 * time.Hour)
	_, ended := c.endedAgain(7)
	require.False(t, ended)
	_, ended = c.endedAgain(8)
	require.False(t, ended)
}

// TestCheckSessionPeerOfAnotherChannel: what a CreateSession on a channel
// that has been replaced tells is not recorded for the one that replaced it.
func TestCheckSessionPeerOfAnotherChannel(t *testing.T) {
	t.Parallel()
	const url = "opc.https://localhost:4843"
	c, err := NewClient(url, InsecureNoSecurity())
	require.NoError(t, err)
	errs := make(chan error, 1)
	channel := func() *uasc.SecureChannel {
		sc, err := uasc.NewHTTPSChannel(url, nil, c.cfg.sechan, errs)
		require.NoError(t, err)
		return sc
	}
	old, now := channel(), channel()
	c.recordPeer(now, errs, false)
	p := c.peer.Load()
	require.NoError(t, c.checkSessionPeer(context.Background(), old, nil))
	require.Same(t, p, c.peer.Load())
	require.NoError(t, c.checkSessionPeer(context.Background(), now, nil))
	require.NotSame(t, p, c.peer.Load())
	require.Same(t, now, c.peer.Load().sc)
}

// TestRecordApplication: a certificate that names no application, or several,
// does not tell which one the server is.
func TestRecordApplication(t *testing.T) {
	t.Parallel()
	c, err := NewClient("opc.tcp://localhost:4840", InsecureNoSecurity())
	require.NoError(t, err)
	c.cfg.sechan.SecurityMode = ua.MessageSecurityModeSign
	tmpl := testpki.CertTemplate("server", "urn:a")
	issue := func() []byte {
		key, err := testpki.NewKey(testpki.CurveP256)
		require.NoError(t, err)
		der, err := uapolicy.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		require.NoError(t, err)
		return der
	}
	one := issue()
	tmpl.URIs = append(tmpl.URIs, testpki.CertTemplate("", "urn:b").URIs...)
	c.recordApplication(issue())
	c.recordApplication(nil)
	require.Empty(t, c.cfg.certValidator.applicationURI())
	c.recordApplication(one)
	require.Equal(t, "urn:a", c.cfg.certValidator.applicationURI())
	tmpl.URIs = tmpl.URIs[1:]
	c.recordApplication(issue())
	require.Equal(t, "urn:a", c.cfg.certValidator.applicationURI(), "the first one counts")
}

// TestRepublishWithoutDeliverMu: the recovery does not hold deliverMu while
// a Republish request is under way, and does not deliver a message that was
// delivered meanwhile (by the gap filling of the publish loop).
func TestRepublishWithoutDeliverMu(t *testing.T) {
	t.Parallel()
	header := newFakeTypes().header
	var c *Client
	sub := &Subscription{SubscriptionID: 1, nextSeq: 1, Notifs: make(chan *PublishNotificationData, 8)}
	sub.delivery = newDeliveryQueue(sub, DeliveryBlock, 0, 22)
	sub.appliedID, sub.appliedEnabled = sub.id(), true
	free := make(chan bool, 1)
	c = handlerClient(t, map[uint16]server.Handler{
		id.RepublishRequestEncodingDefaultBinary: func(_ context.Context, _ *uasc.SecureChannel, r ua.Request, _ uint32) (ua.Response, error) {
			seq := r.(*ua.RepublishRequest).RetransmitSequenceNumber
			switch seq {
			case 1:
				ok := c.deliverMu.TryLock()
				if ok {
					c.deliverMu.Unlock()
				}
				free <- ok
			case 2:
				// delivered meanwhile
				c.deliverMu.Lock()
				sub.lastSeq, sub.nextSeq = 2, 3
				c.deliverMu.Unlock()
			default:
				return nil, ua.StatusBadMessageNotAvailable
			}
			return &ua.RepublishResponse{ResponseHeader: header(r), NotificationMessage: &ua.NotificationMessage{SequenceNumber: seq}}, nil
		},
	}, SkipNamespaceUpdate())
	sub.c = c
	res, err := c.sendRepublishRequestsUpTo(context.Background(), 20, sub, nil)
	require.NoError(t, err)
	require.True(t, <-free, "deliverMu was held across the Republish request")
	require.Equal(t, 1, res.republishedCount)
	c.deliverMu.Lock()
	require.Equal(t, uint32(3), sub.nextSeq)
	c.deliverMu.Unlock()
}
