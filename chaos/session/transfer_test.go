// SPDX-License-Identifier: MIT

package session

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// collector collects the NotificationMessages of one subscription, whichever
// session they came by.
type collector struct {
	subID uint32

	mu       sync.Mutex
	messages map[uint32][]int64 // the values by sequence number
	received int64              // the number of values
	by       map[int]int        // the number of messages by client
	announce int                // Good_SubscriptionTransferred
}

func newCollector(subID uint32) *collector {
	return &collector{subID: subID, messages: map[uint32][]int64{}, by: map[int]int{}}
}

// add takes a message the client received.
func (col *collector) add(client int, m *ua.NotificationMessage) error {
	col.mu.Lock()
	defer col.mu.Unlock()
	var values []int64
	for _, eo := range m.NotificationData {
		switch n := eo.Value.(type) {
		case *ua.DataChangeNotification:
			for _, mi := range n.MonitoredItems {
				if mi.Value.Status != ua.StatusOK {
					return fmt.Errorf("a value with the status %v", mi.Value.Status)
				}
				values = append(values, mi.Value.Value.Value().(int64))
			}
		case *ua.StatusChangeNotification:
			if n.Status != ua.StatusGoodSubscriptionTransferred {
				return fmt.Errorf("StatusChangeNotification %v", n.Status)
			}
			col.announce++
		}
	}
	if len(values) == 0 {
		return nil
	}
	if old, ok := col.messages[m.SequenceNumber]; ok {
		return fmt.Errorf("the message %d was delivered twice: %v and %v", m.SequenceNumber, old, values)
	}
	col.messages[m.SequenceNumber] = values
	col.received += int64(len(values))
	col.by[client]++
	return nil
}

func (col *collector) receivedBy(client int) int {
	col.mu.Lock()
	defer col.mu.Unlock()
	return col.by[client]
}

func (col *collector) count() int64 {
	col.mu.Lock()
	defer col.mu.Unlock()
	return col.received
}

// requireComplete checks that the messages, in the order of their sequence
// numbers, have the values from 1 to last, and that no sequence number is
// missing.
func (col *collector) requireComplete(t *testing.T, last int64) {
	t.Helper()
	col.mu.Lock()
	defer col.mu.Unlock()
	var seqs []uint32
	for s := range col.messages {
		seqs = append(seqs, s)
	}
	slices.Sort(seqs)
	next := int64(1)
	for i, s := range seqs {
		if i > 0 && s != seqs[i-1]+1 {
			t.Errorf("the message %d is missing", seqs[i-1]+1)
		}
		for _, v := range col.messages[s] {
			if v != next {
				t.Fatalf("the message %d has the value %d, want %d", s, v, next)
			}
			next++
		}
	}
	require.Equal(t, last+1, next, "the last value")
}

// transferServer is a server for users with one Variable.
func transferServer(t *testing.T) (*server.NodeNameSpace, *server.Node, *server.Server, string) {
	t.Helper()
	var ns *server.NodeNameSpace
	var node *server.Node
	srv, url := conformkit.NewServerPrepared(t, func(srv *server.Server) {
		ns = server.NewNodeNameSpace(srv, "urn:chaos:session:transfer")
		node = ns.AddNewVariableStringNode("value", int64(1))
	}, testutil.UserServer()...)
	return ns, node, srv, url
}

// subscribeRaw creates a subscription with one item on node that the client
// library does not publish for.
func subscribeRaw(t *testing.T, c *opcua.Client, node *ua.NodeID, queue, perMessage, keepAlive uint32, durable bool) uint32 {
	t.Helper()
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	sub := conformkit.MustSendRaw[ua.CreateSubscriptionResponse](t, c, &ua.CreateSubscriptionRequest{
		RequestedPublishingInterval: 10, RequestedLifetimeCount: 100_000, RequestedMaxKeepAliveCount: keepAlive,
		MaxNotificationsPerPublish: perMessage, PublishingEnabled: true,
	})
	if durable {
		_, err := c.SetSubscriptionDurable(ctx, sub.SubscriptionID, 1)
		require.NoError(t, err)
	}
	if node == nil {
		return sub.SubscriptionID
	}
	res := conformkit.MustSendRaw[ua.CreateMonitoredItemsResponse](t, c, &ua.CreateMonitoredItemsRequest{
		SubscriptionID: sub.SubscriptionID, TimestampsToReturn: ua.TimestampsToReturnNeither,
		ItemsToCreate: []*ua.MonitoredItemCreateRequest{{
			ItemToMonitor:       &ua.ReadValueID{NodeID: node, AttributeID: ua.AttributeIDValue, DataEncoding: &ua.QualifiedName{}},
			MonitoringMode:      ua.MonitoringModeReporting,
			RequestedParameters: &ua.MonitoringParameters{ClientHandle: 1, QueueSize: queue, DiscardOldest: true},
		}},
	})
	require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
	require.Equal(t, queue, res.Results[0].RevisedQueueSize)
	return sub.SubscriptionID
}

// publishOnce sends one Publish request with the acknowledgements.
func publishOnce(c *opcua.Client, acks ...*ua.SubscriptionAcknowledgement) (*ua.PublishResponse, error) {
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	if acks == nil {
		acks = []*ua.SubscriptionAcknowledgement{}
	}
	var out *ua.PublishResponse
	err := c.Send(ctx, &ua.PublishRequest{SubscriptionAcknowledgements: acks}, func(r ua.Response) error {
		out, _ = r.(*ua.PublishResponse)
		return nil
	})
	if err == nil && out == nil {
		err = errors.New("no PublishResponse")
	}
	return out, err
}

// TestTransferWithPublishInFlight moves a subscription between the sessions of
// a user while it reports values and both have Publish requests queued. No
// message gets lost or is sent twice: each is the answer to a Publish request
// of the session that had the subscription at the time (OPC 10000-4
// §5.14.7).
func TestTransferWithPublishInFlight(t *testing.T) {
	ns, node, _, url := transferServer(t)
	clients := []*opcua.Client{
		conformkit.NewClient(t, url, testutil.AsUser("alice")...),
		conformkit.NewClient(t, url, testutil.AsUser("alice")...),
	}
	subID := subscribeRaw(t, clients[0], node.ID(), 100, 7, 10, false)
	// Subscriptions without items: a session has Publish requests queued
	// also while it does not have the other one.
	for _, c := range clients {
		subscribeRaw(t, c, nil, 0, 0, 10, false)
	}
	col := newCollector(subID)
	wd := chaoskit.NewWatchdog(t)
	defer wd.Close()
	var sink chaoskit.ErrSink
	var wg sync.WaitGroup
	stop := make(chan struct{})
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	for i, c := range clients {
		for range 3 {
			wg.Go(func() {
				var acks []*ua.SubscriptionAcknowledgement
				for !stopped() {
					var res *ua.PublishResponse
					if err := wd.Do("Publish", func() (err error) { res, err = publishOnce(c, acks...); return err }); err != nil {
						sink.Addf("Publish of client %d: %v", i, err)
						return
					}
					acks = nil
					if res.SubscriptionID != subID {
						continue
					}
					if err := col.add(i, res.NotificationMessage); err != nil {
						sink.Addf("client %d: %v", i, err)
						return
					}
					if len(res.NotificationMessage.NotificationData) > 0 {
						acks = []*ua.SubscriptionAcknowledgement{{SubscriptionID: subID, SequenceNumber: res.NotificationMessage.SequenceNumber}}
					}
				}
			})
		}
	}
	// The writer stays within the queue of the item.
	var written atomic.Int64
	written.Store(1)
	var writer sync.WaitGroup
	stopWriter := make(chan struct{})
	writer.Go(func() {
		for {
			select {
			case <-stopWriter:
				return
			default:
			}
			if written.Load()-col.count() >= 60 {
				time.Sleep(time.Millisecond)
				continue
			}
			_ = ns.SetAttribute(node.ID(), ua.AttributeIDValue, server.DataValueFromValue(written.Add(1)))
		}
	})

	const transfers = 40
	for n := range transfers {
		to := 1 - n%2
		// The session that has the subscription received something.
		from := col.receivedBy(1 - to)
		if !chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return col.receivedBy(1-to) > from || sink.Len() > 0 }) {
			t.Errorf("transfer %d: the session %d receives nothing", n, 1-to)
			break
		}
		if sink.Len() > 0 {
			break
		}
		ctx, cancel := chaoskit.OpCtx()
		var res *ua.TransferSubscriptionsResponse
		err := wd.Do("TransferSubscriptions", func() (err error) {
			res, err = clients[to].TransferSubscriptions(ctx, []uint32{subID}, false)
			return err
		})
		cancel()
		if err != nil || res.Results[0].StatusCode != ua.StatusOK {
			t.Errorf("transfer %d: %v %+v", n, err, res)
			break
		}
	}
	close(stopWriter)
	wd.Wait("the writer", &writer)
	complete := chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return col.count() >= written.Load() || sink.Len() > 0 })
	close(stop)
	wd.Wait("the publishers", &wg)
	sink.Report(t)
	require.True(t, complete, "received %d of %d values", col.count(), written.Load())
	col.requireComplete(t, written.Load())
	require.Positive(t, col.announce, "no session was told of a transfer")
	t.Logf("%d values in %d messages, %v by client, %d transfers announced", col.count(), len(col.messages), col.by, col.announce)
}

// TestDurableSubscriptionOfLostClient: the client of a durable subscription is
// lost with the messages the server sent it last. Another session of its user
// takes the subscription over, gets those with Republish (the
// AvailableSequenceNumbers of the TransferResult, OPC 10000-4 §5.14.7.2) and
// everything queued since, with none lost and in order.
func TestDurableSubscriptionOfLostClient(t *testing.T) {
	const values = 400 // beyond the queue of a normal subscription
	ns, node, _, url := transferServer(t)
	var port int
	_, err := fmt.Sscanf(url, "opc.tcp://localhost:%d", &port)
	require.NoError(t, err)
	proxy := testutil.NewChaosProxy(t, fmt.Sprintf("localhost:%d", port), chaoskit.Seed(t))
	wd := chaoskit.NewWatchdog(t)
	defer wd.Close()

	const lostClients = 3
	var cols [lostClients]*collector
	var publishers sync.WaitGroup
	for i := range lostClients {
		c := conformkit.NewClient(t, proxy.EndpointURL(), testutil.AsUser("alice")...)
		cols[i] = newCollector(subscribeRaw(t, c, node.ID(), 1000, 40, 30_000, true))
		for range 2 {
			publishers.Go(func() {
				for {
					res, err := publishOnce(c)
					if err != nil {
						return // the connection is lost
					}
					if err := cols[i].add(0, res.NotificationMessage); err != nil {
						t.Error(err)
					}
				}
			})
		}
	}
	for i := range cols {
		require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return cols[i].count() == 1 }), "the first value")
	}
	// What the server sends from here on gets lost.
	var dropped atomic.Int64
	proxy.SetFrameMangle(testutil.ServerToClient, func(m []byte) [][]byte {
		if string(m[:3]) == "MSG" {
			dropped.Add(1)
			return nil
		}
		return [][]byte{m}
	})
	write := func(from, to int64) {
		for v := from; v <= to; v++ {
			_ = ns.SetAttribute(node.ID(), ua.AttributeIDValue, server.DataValueFromValue(v))
		}
	}
	write(2, 100)
	require.True(t, chaoskit.Eventually(chaoskit.SettleLimit, func() bool { return dropped.Load() >= 2*lostClients }), "every Publish request is answered")
	proxy.SetRefuse(true)
	proxy.DropAll()
	wd.Wait("the publishers of the lost clients", &publishers)
	write(101, values)

	for i, col := range cols {
		c := conformkit.NewClient(t, url, testutil.AsUser("alice")...)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		res, err := c.TransferSubscriptions(ctx, []uint32{col.subID}, false)
		require.NoError(t, err)
		require.Equal(t, ua.StatusOK, res.Results[0].StatusCode)
		lost := 0
		for _, s := range res.Results[0].AvailableSequenceNumbers {
			if _, ok := col.messages[s]; ok {
				continue // received and not acknowledged
			}
			m, err := c.Republish(ctx, col.subID, s)
			require.NoError(t, err)
			require.Equal(t, s, m.NotificationMessage.SequenceNumber)
			require.NoError(t, col.add(1, m.NotificationMessage))
			lost++
		}
		require.Positive(t, lost, "client %d lost no message", i)
		for col.count() < values {
			p, err := publishOnce(c)
			require.NoError(t, err)
			require.Equal(t, col.subID, p.SubscriptionID)
			require.NoError(t, col.add(1, p.NotificationMessage))
		}
		col.requireComplete(t, values)
		cancel()
	}
}
