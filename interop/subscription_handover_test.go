//go:build interop

// SPDX-License-Identifier: MIT

// Republish and TransferSubscriptions with another stack: the message that was
// not acknowledged is the one Republish returns, and a subscription that was
// transferred goes on delivering in the session that took it over.
// COVERAGE.md: subscriptions / subscription.client.republish,
// subscription.client.transfer, subscription.server.republish,
// subscription.server.transfer

package interop

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	opcua "github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// handoverHandle is the client handle of the monitored item of a
// manualSubscription.
const handoverHandle uint32 = 7

// manualSubscription is a subscription with one monitored item that is driven
// with single requests instead of the publish loop of the client: a message
// stays unacknowledged, and so available for Republish (Part 4 §5.14.5.1), until
// the test acknowledges it.
type manualSubscription struct {
	id     uint32
	nodeID *ua.NodeID
}

// newManualSubscription creates it in the session of c. The interval and the
// keep-alive count are short, so that a Publish is answered soon when there is
// nothing to report.
func newManualSubscription(ctx context.Context, t *testing.T, c *opcua.Client, nodeID *ua.NodeID) *manualSubscription {
	t.Helper()
	s := &manualSubscription{nodeID: nodeID}
	err := c.Send(ctx, &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: 100,
		RequestedLifetimeCount:      3000,
		RequestedMaxKeepAliveCount:  10,
		PublishingEnabled:           true,
	}, func(r ua.Response) error {
		s.id = r.(*ua.CreateSubscriptionResponse).SubscriptionID
		return nil
	})
	if err != nil {
		t.Fatalf("CreateSubscription: %v", err)
	}
	cleanup.Register(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Gone already when it was transferred to a session that has closed.
		_ = c.Send(ctx, &ua.DeleteSubscriptionsRequest{SubscriptionIDs: []uint32{s.id}}, func(ua.Response) error { return nil })
	})
	item := opcua.NewMonitoredItemCreateRequestWithDefaults(nodeID, ua.AttributeIDValue, handoverHandle)
	item.RequestedParameters.SamplingInterval = 50
	item.RequestedParameters.QueueSize = 100
	var res []*ua.MonitoredItemCreateResult
	err = c.Send(ctx, &ua.CreateMonitoredItemsRequest{
		SubscriptionID:     s.id,
		TimestampsToReturn: ua.TimestampsToReturnBoth,
		ItemsToCreate:      []*ua.MonitoredItemCreateRequest{item},
	}, func(r ua.Response) error {
		res = r.(*ua.CreateMonitoredItemsResponse).Results
		return nil
	})
	if err != nil || len(res) != 1 || res[0].StatusCode != ua.StatusOK {
		t.Fatalf("CreateMonitoredItems(%v): %v, %+v", nodeID, err, res)
	}
	return s
}

// publish sends one PublishRequest in the session of c.
func publish(ctx context.Context, c *opcua.Client, acks ...*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
	var resp *ua.PublishResponse
	err := c.Send(ctx, &ua.PublishRequest{SubscriptionAcknowledgements: acks}, func(r ua.Response) error {
		resp = r.(*ua.PublishResponse)
		return nil
	})
	return resp, err
}

// messageValues are the Int32 values of the item of a manualSubscription in nm.
func messageValues(nm *ua.NotificationMessage) []int32 {
	var out []int32
	if nm == nil {
		return nil
	}
	for _, d := range nm.NotificationData {
		if dcn, ok := d.Value.(*ua.DataChangeNotification); ok {
			out = append(out, int32sFromDCN(dcn, handoverHandle)...)
		}
	}
	return out
}

// awaitValue publishes in the session of c, without acknowledging anything,
// until a message of s has the value want; it returns the messages that arrived,
// which the server keeps for Republish.
func (s *manualSubscription) awaitValue(ctx context.Context, t *testing.T, c *opcua.Client, want int32) []*ua.NotificationMessage {
	t.Helper()
	var got []*ua.NotificationMessage
	for {
		resp, err := publish(ctx, c)
		if err != nil {
			t.Fatalf("Publish while waiting for the value %d: %v (messages so far: %v)", want, err, describeMessages(got))
		}
		if resp.SubscriptionID != s.id || len(messageValues(resp.NotificationMessage)) == 0 {
			continue // keep-alive or status change
		}
		got = append(got, resp.NotificationMessage)
		if slices.Contains(messageValues(resp.NotificationMessage), want) {
			return got
		}
	}
}

func describeMessages(msgs []*ua.NotificationMessage) []string {
	out := make([]string, 0, len(msgs))
	for _, nm := range msgs {
		vals := make([]string, 0, 1)
		for _, v := range messageValues(nm) {
			vals = append(vals, strconv.Itoa(int(v)))
		}
		out = append(out, "#"+strconv.FormatUint(uint64(nm.SequenceNumber), 10)+"="+strings.Join(vals, ","))
	}
	return out
}

// sameItems reports whether two data change messages have the same values with
// the same source timestamps.
func sameItems(a, b *ua.NotificationMessage) bool {
	items := func(nm *ua.NotificationMessage) (out []string) {
		for _, d := range nm.NotificationData {
			if dcn, ok := d.Value.(*ua.DataChangeNotification); ok {
				for _, mi := range dcn.MonitoredItems {
					v, _ := json.Marshal(mi.Value.Value.Value())
					out = append(out, strconv.FormatUint(uint64(mi.ClientHandle), 10)+" "+string(v)+" "+mi.Value.SourceTimestamp.UTC().Format(time.RFC3339Nano))
				}
			}
		}
		return out
	}
	return slices.Equal(items(a), items(b))
}

func handoverCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cleanup.Register(t, cancel)
	return ctx
}

// assertPeerRepublish: the server of a peer returns the very message that was
// sent and not acknowledged (Part 4 §5.14.6), no longer has it once it was
// acknowledged (§5.14.5), and refuses what it never sent. ackRepublished is its
// answer to the acknowledgement of a message that it has republished: Good,
// because a message stays available until the client acknowledges it
// (§5.14.1.1), unless docs/interop-gaps.md records another answer.
func assertPeerRepublish(t *testing.T, endpoint string, ackRepublished ua.StatusCode) {
	t.Helper()
	ctx := handoverCtx(t)
	c := dialClient(t, endpoint)
	_, nsIdx := findNS(t, c)
	nodeID := ua.NewStringNodeID(nsIdx, "Access.ReadWrite")
	s := newManualSubscription(ctx, t, c, nodeID)
	writeInt32(t, c, ctx, nodeID, 471101)
	sent := s.awaitValue(ctx, t, c, 471101)
	t.Logf("messages without an acknowledgement: %v", describeMessages(sent))

	for _, want := range sent {
		resp, err := c.Republish(ctx, s.id, want.SequenceNumber)
		if err != nil {
			t.Errorf("Republish of message %d, which was not acknowledged: %v, want the message", want.SequenceNumber, err)
			continue
		}
		got := resp.NotificationMessage
		if got == nil || got.SequenceNumber != want.SequenceNumber || !sameItems(got, want) {
			t.Errorf("Republish returned %v, want the message sent before, %v", describeMessages([]*ua.NotificationMessage{got}), describeMessages([]*ua.NotificationMessage{want}))
		}
	}

	acknowledge := func(seq uint32) ua.StatusCode {
		t.Helper()
		resp, err := publish(ctx, c, &ua.SubscriptionAcknowledgement{SubscriptionID: s.id, SequenceNumber: seq})
		if err != nil {
			t.Fatalf("Publish with the acknowledgement of message %d: %v", seq, err)
		}
		if len(resp.Results) != 1 {
			t.Fatalf("Publish with the acknowledgement of message %d: %d results, want 1", seq, len(resp.Results))
		}
		return resp.Results[0]
	}
	if got := acknowledge(sent[0].SequenceNumber); got != ackRepublished {
		t.Errorf("acknowledgement of message %d after its Republish: %v, want %v", sent[0].SequenceNumber, got, ackRepublished)
	}

	writeInt32(t, c, ctx, nodeID, 471102)
	later := s.awaitValue(ctx, t, c, 471102)
	last := later[len(later)-1].SequenceNumber
	if got := acknowledge(last); got != ua.StatusOK {
		t.Errorf("acknowledgement of message %d: %v, want Good", last, got)
	}
	if _, err := c.Republish(ctx, s.id, last); !errors.Is(err, ua.StatusBadMessageNotAvailable) {
		t.Errorf("Republish of message %d after its acknowledgement: %v, want BadMessageNotAvailable", last, err)
	}
	if _, err := c.Republish(ctx, s.id, last+4242); !errors.Is(err, ua.StatusBadMessageNotAvailable) {
		t.Errorf("Republish of a message that was never sent: %v, want BadMessageNotAvailable", err)
	}
	if _, err := c.Republish(ctx, s.id+1000, 1); !errors.Is(err, ua.StatusBadSubscriptionIDInvalid) {
		t.Errorf("Republish for an unknown subscription: %v, want BadSubscriptionIdInvalid", err)
	}
}

// assertPeerTransferDelivers: a second session of test-user takes over the
// subscription of the first (Part 4 §5.14.7: the same user), gets the messages
// the first did not acknowledge with Republish, and the changes from then on
// with Publish.
func assertPeerTransferDelivers(t *testing.T, endpoint string) {
	t.Helper()
	ctx := handoverCtx(t)
	c1 := dialSecureUser(t, endpoint, "test-user", "test-password")
	c2 := dialSecureUser(t, endpoint, "test-user", "test-password")
	_, nsIdx := findNS(t, c1)
	nodeID := ua.NewStringNodeID(nsIdx, "Access.ReadWrite")
	s := newManualSubscription(ctx, t, c1, nodeID)
	writeInt32(t, c1, ctx, nodeID, 471201)
	sent := s.awaitValue(ctx, t, c1, 471201)
	t.Logf("messages without an acknowledgement: %v", describeMessages(sent))

	resp, err := c2.TransferSubscriptions(ctx, []uint32{s.id, s.id + 1000}, false)
	if err != nil {
		t.Fatalf("TransferSubscriptions: %v", err)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("TransferSubscriptions: %d results, want 2", len(resp.Results))
	}
	if got := resp.Results[1].StatusCode; got != ua.StatusBadSubscriptionIDInvalid {
		t.Errorf("transfer of an unknown subscription: %v, want BadSubscriptionIdInvalid", got)
	}
	if got := resp.Results[0].StatusCode; got != ua.StatusOK {
		t.Fatalf("transfer between two sessions of test-user: %v, want Good", got)
	}
	t.Logf("available after the transfer: %v", resp.Results[0].AvailableSequenceNumbers)
	for _, want := range sent {
		if !slices.Contains(resp.Results[0].AvailableSequenceNumbers, want.SequenceNumber) {
			t.Errorf("available after the transfer: %v, without the message %d that was not acknowledged", resp.Results[0].AvailableSequenceNumbers, want.SequenceNumber)
			continue
		}
		got, err := c2.Republish(ctx, s.id, want.SequenceNumber)
		if err != nil {
			t.Errorf("Republish of message %d in the new session: %v", want.SequenceNumber, err)
		} else if !sameItems(got.NotificationMessage, want) {
			t.Errorf("Republish in the new session returned %v, want %v", describeMessages([]*ua.NotificationMessage{got.NotificationMessage}), describeMessages([]*ua.NotificationMessage{want}))
		}
	}

	writeInt32(t, c1, ctx, nodeID, 471202)
	later := s.awaitValue(ctx, t, c2, 471202)
	t.Logf("messages in the new session: %v", describeMessages(later))
	if first, last := later[0].SequenceNumber, sent[len(sent)-1].SequenceNumber; first <= last {
		t.Errorf("the first message in the new session has number %d, want one after %d", first, last)
	}
}

// assertPeerTransferNeedsIdentity: two anonymous sessions without message
// security have nothing that shows they belong to the same client, so a transfer
// between them is refused (Part 4 §5.14.7: anonymous sessions need the same
// ApplicationUri and the MessageSecurityMode Sign or SignAndEncrypt).
func assertPeerTransferNeedsIdentity(t *testing.T, endpoint string) {
	t.Helper()
	if got := transferBetween(t, dialClient(t, endpoint), dialClient(t, endpoint)); got != ua.StatusBadUserAccessDenied {
		t.Errorf("anonymous → anonymous on MessageSecurityMode None: %v, want BadUserAccessDenied", got)
	}
}

// ---------------------------------------------------------------------------
// The client of a peer against the go-opcua server
// ---------------------------------------------------------------------------

// peerMessage is a NotificationMessage as the stack of a peer decoded it
// (opcua-interop docs/CONTAINER_CONTRACT.md, transfer-subscriptions).
type peerMessage struct {
	Retransmit     uint32        `json:"retransmitSequenceNumber"`
	StatusCode     statusCodeObj `json:"statusCode"`
	SequenceNumber uint32        `json:"sequenceNumber"`
	Values         []struct {
		ClientHandle uint32 `json:"clientHandle"`
		DataValue    struct {
			Value           json.RawMessage `json:"value"`
			SourceTimestamp string          `json:"sourceTimestamp"`
		} `json:"dataValue"`
	} `json:"values"`
}

// int32s returns the values of the message; an item of another client handle or
// a value that is not a number fails the test.
func (m peerMessage) int32s(t *testing.T) []int32 {
	t.Helper()
	var out []int32
	for _, v := range m.Values {
		n, err := strconv.ParseInt(strings.Trim(string(v.DataValue.Value), `"`), 10, 32)
		if err != nil || v.ClientHandle != handoverHandle {
			t.Fatalf("message %d: client handle %d, value %s, want handle %d and an Int32", m.SequenceNumber, v.ClientHandle, v.DataValue.Value, handoverHandle)
		}
		out = append(out, int32(n))
	}
	return out
}

type peerTransfer struct {
	SubscriptionID uint32        `json:"subscriptionId"`
	StatusCode     statusCodeObj `json:"statusCode"`
	Available      []uint32      `json:"availableSequenceNumbers"`
	Republished    []peerMessage `json:"republished"`
	Notifications  []peerMessage `json:"notifications"`
}

// peerHandover is a go-opcua server with a subscription of a go-opcua client of
// test-user, and the client of a peer that takes it over.
type peerHandover struct {
	env, image, pki string
	endpoint        string
	owner           *opcua.Client
	nodeID          *ua.NodeID
	sub             *manualSubscription
	sent            []*ua.NotificationMessage
}

func newPeerHandover(t *testing.T, env, image, pki string) *peerHandover {
	t.Helper()
	requireAdapterClientFeature(t, env, image, "transfer-recovery")
	h := &peerHandover{env: env, image: image, pki: pki, endpoint: startSecureGoServer(t)}
	h.owner = dialSecureUser(t, h.endpoint, "test-user", "test-password")
	ctx, nsIdx := handoverCtx(t), uint16(0)
	_, nsIdx = findNS(t, h.owner)
	h.nodeID = ua.NewStringNodeID(nsIdx, "Scalar.Int32")
	h.sub = newManualSubscription(ctx, t, h.owner, h.nodeID)
	writeInt32(t, h.owner, ctx, h.nodeID, 471301)
	h.sent = h.sub.awaitValue(ctx, t, h.owner, 471301)
	t.Logf("messages the owner did not acknowledge: %v", describeMessages(h.sent))
	return h
}

// transfer runs transfer-subscriptions of the peer over Basic256Sha256
// SignAndEncrypt and returns the outcome with the one result.
func (h *peerHandover) transfer(t *testing.T, subID uint32, args ...string) (adapterResult, peerTransfer) {
	t.Helper()
	r := runSecureAdapterClientResult(t, h.env, h.image, h.pki, h.endpoint, "transfer-subscriptions", "Basic256Sha256", "SignAndEncrypt",
		append(args, "--subscription-id", strconv.FormatUint(uint64(subID), 10))...)
	var items []peerTransfer
	if err := json.Unmarshal(r.Results, &items); err != nil || len(items) != 1 {
		t.Fatalf("transfer-subscriptions: %d results, want 1 (%v): serviceResult=%s error=%s raw=%s", len(items), err, r.ServiceResult, r.Error, r.Results)
	}
	return r, items[0]
}

var handoverUser = []string{"--username", "test-user", "--password", "test-password"}

// assertPeerClientRepublish: the client of a peer takes the subscription over
// and gets, with Republish, the messages its first session never acknowledged,
// value for value (Part 4 §5.14.6, §5.14.7).
func assertPeerClientRepublish(t *testing.T, env, image, pki string) {
	t.Helper()
	h := newPeerHandover(t, env, image, pki)
	r, got := h.transfer(t, h.sub.id, append([]string{"--republish-available", "true"}, handoverUser...)...)
	if !r.Success || !statusCodeIs(got.StatusCode, ua.StatusOK) {
		t.Fatalf("transfer and republish: success %v, transfer %s, service result %s, error %s, results %s", r.Success, got.StatusCode, r.ServiceResult, r.Error, r.Results)
	}
	var want []uint32
	for _, nm := range h.sent {
		want = append(want, nm.SequenceNumber)
	}
	if !slices.Equal(got.Available, want) || len(got.Republished) != len(want) {
		t.Fatalf("available %v and %d republished messages, want the messages %v: %s", got.Available, len(got.Republished), want, r.Results)
	}
	for i, m := range got.Republished {
		sent := h.sent[i]
		if m.Retransmit != sent.SequenceNumber || m.SequenceNumber != sent.SequenceNumber || !statusCodeIs(m.StatusCode, ua.StatusOK) {
			t.Errorf("Republish(%d): %s, message %d, want Good and message %d", m.Retransmit, m.StatusCode, m.SequenceNumber, sent.SequenceNumber)
		}
		if vals := m.int32s(t); !slices.Equal(vals, messageValues(sent)) {
			t.Errorf("message %d has the values %v for the peer, %v were sent", m.SequenceNumber, vals, messageValues(sent))
		}
	}
}

// assertPeerClientTransfer: the client of a peer takes over a live subscription
// and receives the changes from then on (Part 4 §5.14.7). Another user and an
// unknown subscription are refused first, and leave it where it is.
func assertPeerClientTransfer(t *testing.T, env, image, pki string) {
	t.Helper()
	h := newPeerHandover(t, env, image, pki)
	if _, got := h.transfer(t, h.sub.id); !statusCodeIs(got.StatusCode, ua.StatusBadUserAccessDenied) {
		t.Errorf("an anonymous session takes the subscription of test-user: %s, want BadUserAccessDenied", got.StatusCode)
	}
	if _, got := h.transfer(t, h.sub.id+1000, handoverUser...); !statusCodeIs(got.StatusCode, ua.StatusBadSubscriptionIDInvalid) {
		t.Errorf("an unknown subscription: %s, want BadSubscriptionIdInvalid", got.StatusCode)
	}

	// The owner goes on writing while the peer has the subscription.
	stop := make(chan struct{})
	stopped := make(chan int32)
	go func() {
		last := int32(471400)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				stopped <- last
				return
			case <-tick.C:
			}
			resp, err := h.owner.Write(context.Background(), &ua.WriteRequest{NodesToWrite: []*ua.WriteValue{{
				NodeID: h.nodeID, AttributeID: ua.AttributeIDValue,
				Value: &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(last + 1)},
			}}})
			if err == nil && resp.Results[0] == ua.StatusOK {
				last++
			}
		}
	}()
	r, got := h.transfer(t, h.sub.id, append([]string{"--notifications", "3", "--timeout-ms", "20000"}, handoverUser...)...)
	close(stop)
	last := <-stopped
	if !r.Success || !statusCodeIs(got.StatusCode, ua.StatusOK) {
		t.Fatalf("transfer: success %v, transfer %s, service result %s, error %s, results %s (the owner wrote up to %d)", r.Success, got.StatusCode, r.ServiceResult, r.Error, r.Results, last)
	}
	prev, prevSeq, n := int32(471300), h.sent[len(h.sent)-1].SequenceNumber, 0
	for _, m := range got.Notifications {
		if m.SequenceNumber <= prevSeq {
			t.Errorf("message %d after message %d", m.SequenceNumber, prevSeq)
		}
		prevSeq = m.SequenceNumber
		for _, v := range m.int32s(t) {
			if v <= prev || v > last {
				t.Errorf("value %d after %d, want the values the owner wrote, in order, up to %d", v, prev, last)
			}
			prev, n = v, n+1
		}
	}
	if n < 3 || prev <= 471400 {
		t.Errorf("%d values after the transfer, up to %d, want 3 or more of those written since: %s", n, prev, r.Results)
	}
}

func TestOpen62541Server_ClientRepublish(t *testing.T) {
	t.Run("coverage/subscription.client.republish/go-client-to-open62541-server", func(t *testing.T) {
		assertPeerRepublish(t, startOpen62541Server(t).endpoint, ua.StatusOK)
	})
}

func TestOpen62541Server_ClientTransferSubscriptions(t *testing.T) {
	t.Run("coverage/subscription.client.transfer/go-client-to-open62541-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startOpen62541SecureServer(t).endpoint)
	})
}

func TestGoServer_Open62541Client_Republish(t *testing.T) {
	t.Run("coverage/subscription.server.republish/open62541-client-to-go-server", func(t *testing.T) {
		assertPeerClientRepublish(t, "OPEN62541_IMAGE", defaultOpen62541Image, "open62541-client")
	})
}

func TestGoServer_Open62541Client_TransferSubscriptions(t *testing.T) {
	t.Run("coverage/subscription.server.transfer/open62541-client-to-go-server", func(t *testing.T) {
		assertPeerClientTransfer(t, "OPEN62541_IMAGE", defaultOpen62541Image, "open62541-client")
	})
}

func TestMiloServer_ClientRepublish(t *testing.T) {
	t.Run("coverage/subscription.client.republish/go-client-to-milo-server", func(t *testing.T) {
		assertPeerRepublish(t, startMiloServer(t).endpoint, ua.StatusOK)
	})
}

func TestMiloServer_ClientTransferSubscriptions(t *testing.T) {
	t.Run("coverage/subscription.client.transfer/go-client-to-milo-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startMiloSecureServer(t).endpoint)
	})
}

func TestGoServer_MiloClient_Republish(t *testing.T) {
	t.Run("coverage/subscription.server.republish/milo-client-to-go-server", func(t *testing.T) {
		assertPeerClientRepublish(t, "MILO_IMAGE", defaultMiloImage, "milo-client")
	})
}

func TestGoServer_MiloClient_TransferSubscriptions(t *testing.T) {
	t.Run("coverage/subscription.server.transfer/milo-client-to-go-server", func(t *testing.T) {
		assertPeerClientTransfer(t, "MILO_IMAGE", defaultMiloImage, "milo-client")
	})
}

func TestAsyncOpcuaServer_ClientRepublish(t *testing.T) {
	requireAsyncOpcuaImage(t)
	t.Run("coverage/subscription.client.republish/go-client-to-async-opcua-server", func(t *testing.T) {
		assertPeerRepublish(t, startAsyncOpcuaServer(t).endpoint, ua.StatusOK)
	})
}

func TestAsyncOpcuaServer_ClientTransferSubscriptions(t *testing.T) {
	requireAsyncOpcuaImage(t)
	t.Run("coverage/subscription.client.transfer/go-client-to-async-opcua-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startAsyncOpcuaSecureServer(t).endpoint)
	})
}

func TestGoServer_AsyncOpcuaClient_Republish(t *testing.T) {
	requireAsyncOpcuaImage(t)
	t.Run("coverage/subscription.server.republish/async-opcua-client-to-go-server", func(t *testing.T) {
		assertPeerClientRepublish(t, asyncOpcuaEnv, defaultAsyncOpcuaImage, "async-opcua-client")
	})
}

func TestGoServer_AsyncOpcuaClient_TransferSubscriptions(t *testing.T) {
	requireAsyncOpcuaImage(t)
	t.Run("coverage/subscription.server.transfer/async-opcua-client-to-go-server", func(t *testing.T) {
		assertPeerClientTransfer(t, asyncOpcuaEnv, defaultAsyncOpcuaImage, "async-opcua-client")
	})
}

func TestAsyncuaServer_ClientRepublish(t *testing.T) {
	requireAsyncuaImage(t)
	t.Run("coverage/subscription.client.republish/go-client-to-asyncua-server", func(t *testing.T) {
		assertPeerRepublish(t, startAsyncuaServer(t).endpoint, ua.StatusOK)
	})
}

func TestAsyncuaServer_ClientTransferSubscriptions(t *testing.T) {
	requireAsyncuaImage(t)
	t.Run("coverage/subscription.client.transfer/go-client-to-asyncua-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startAsyncuaSecureServer(t).endpoint)
	})
	t.Run("anonymous without message security", func(t *testing.T) {
		assertPeerTransferNeedsIdentity(t, startAsyncuaServer(t).endpoint)
	})
}

func TestGoServer_AsyncuaClient_Republish(t *testing.T) {
	requireAsyncuaImage(t)
	t.Run("coverage/subscription.server.republish/asyncua-client-to-go-server", func(t *testing.T) {
		assertPeerClientRepublish(t, asyncuaEnv, defaultAsyncuaImage, asyncuaClientPKI)
	})
}

func TestGoServer_AsyncuaClient_TransferSubscriptions(t *testing.T) {
	requireAsyncuaImage(t)
	t.Run("coverage/subscription.server.transfer/asyncua-client-to-go-server", func(t *testing.T) {
		assertPeerClientTransfer(t, asyncuaEnv, defaultAsyncuaImage, asyncuaClientPKI)
	})
}

func TestNodeOpcuaServer_ClientRepublish(t *testing.T) {
	requireNodeOpcuaImage(t)
	t.Run("coverage/subscription.client.republish/go-client-to-node-opcua-server", func(t *testing.T) {
		assertPeerRepublish(t, startNodeOpcuaServer(t).endpoint, ua.StatusOK)
	})
}

func TestNodeOpcuaServer_ClientTransferSubscriptions(t *testing.T) {
	requireNodeOpcuaImage(t)
	t.Run("coverage/subscription.client.transfer/go-client-to-node-opcua-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startNodeOpcuaSecureServer(t).endpoint)
	})
	t.Run("anonymous without message security", func(t *testing.T) {
		assertPeerTransferNeedsIdentity(t, startNodeOpcuaServer(t).endpoint)
	})
}

func TestGoServer_NodeOpcuaClient_Republish(t *testing.T) {
	requireNodeOpcuaImage(t)
	t.Run("coverage/subscription.server.republish/node-opcua-client-to-go-server", func(t *testing.T) {
		assertPeerClientRepublish(t, nodeOpcuaEnv, defaultNodeOpcuaImage, "node-opcua-client")
	})
}

func TestGoServer_NodeOpcuaClient_TransferSubscriptions(t *testing.T) {
	requireNodeOpcuaImage(t)
	t.Run("coverage/subscription.server.transfer/node-opcua-client-to-go-server", func(t *testing.T) {
		assertPeerClientTransfer(t, nodeOpcuaEnv, defaultNodeOpcuaImage, "node-opcua-client")
	})
}

func TestDotnetServer_ClientRepublish(t *testing.T) {
	t.Run("coverage/subscription.client.republish/go-client-to-dotnet-server", func(t *testing.T) {
		assertPeerRepublish(t, startDotnetServer(t).endpoint, ua.StatusOK)
	})
}

func TestDotnetServer_ClientTransferSubscriptions(t *testing.T) {
	t.Run("coverage/subscription.client.transfer/go-client-to-dotnet-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startDotnetSecureServer(t).endpoint)
	})
	t.Run("anonymous without message security", func(t *testing.T) {
		assertPeerTransferNeedsIdentity(t, startDotnetServer(t).endpoint)
	})
}

func TestGoServer_DotnetClient_Republish(t *testing.T) {
	t.Run("coverage/subscription.server.republish/dotnet-client-to-go-server", func(t *testing.T) {
		assertPeerClientRepublish(t, dotnetEnv, defaultDotnetImage, "dotnet-client")
	})
}

func TestGoServer_DotnetClient_TransferSubscriptions(t *testing.T) {
	t.Run("coverage/subscription.server.transfer/dotnet-client-to-go-server", func(t *testing.T) {
		assertPeerClientTransfer(t, dotnetEnv, defaultDotnetImage, "dotnet-client")
	})
}

func TestO6PythonServer_ClientRepublish(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.client.republish/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerRepublish(t, startO6PythonServer(t).endpoint, ua.StatusOK)
	})
}

func TestO6PythonServer_ClientTransferSubscriptions(t *testing.T) {
	requireO6PythonImage(t)
	t.Run("coverage/subscription.client.transfer/go-client-to-o6-python-server", func(t *testing.T) {
		assertPeerTransferDelivers(t, startO6PythonSecureServer(t).endpoint)
	})
	t.Run("anonymous without message security", func(t *testing.T) {
		assertPeerTransferNeedsIdentity(t, startO6PythonServer(t).endpoint)
	})
}
