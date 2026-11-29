// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// subscriptionServices are the requests of the Subscription Service Set
// (Part 4 §5.14) and the MonitoredItem Service Set (§5.13).
var subscriptionServices = []uint16{
	id.CreateMonitoredItemsRequestEncodingDefaultBinary,
	id.ModifyMonitoredItemsRequestEncodingDefaultBinary,
	id.SetMonitoringModeRequestEncodingDefaultBinary,
	id.SetTriggeringRequestEncodingDefaultBinary,
	id.DeleteMonitoredItemsRequestEncodingDefaultBinary,
	id.CreateSubscriptionRequestEncodingDefaultBinary,
	id.ModifySubscriptionRequestEncodingDefaultBinary,
	id.SetPublishingModeRequestEncodingDefaultBinary,
	id.PublishRequestEncodingDefaultBinary,
	id.RepublishRequestEncodingDefaultBinary,
	id.TransferSubscriptionsRequestEncodingDefaultBinary,
	id.DeleteSubscriptionsRequestEncodingDefaultBinary,
}

// withoutSubscriptions returns the handlers of a server that supports none of
// subscriptionServices and answers them with status.
func withoutSubscriptions(status ua.StatusCode) map[uint16]server.Handler {
	h := map[uint16]server.Handler{}
	for _, s := range subscriptionServices {
		h[s] = refuse(status)
	}
	return h
}

// refuse answers every request with a ServiceFault.
func refuse(status ua.StatusCode) server.Handler {
	return func(context.Context, *uasc.SecureChannel, ua.Request, uint32) (ua.Response, error) {
		return nil, status
	}
}

// addWatchNodes adds the Int32 Variables a and b.
func addWatchNodes(t *testing.T, srv *server.Server) (a, b *ua.NodeID) {
	t.Helper()
	ns := server.NewNodeNameSpace(srv, "urn:test:watch")
	root, err := srv.Namespace(0)
	require.NoError(t, err)
	root.Objects().AddRef(ns.Objects(), id.HasComponent, true)
	ids := make([]*ua.NodeID, 2)
	for i, name := range []string{"a", "b"} {
		v := ns.AddNewVariableStringNode(name, int32(i))
		ns.Objects().AddRef(v, id.HasComponent, true)
		ids[i] = v.ID()
	}
	return ids[0], ids[1]
}

// writeInt32 writes the Value of n with c.
func writeInt32(t *testing.T, c *opcua.Client, n *ua.NodeID, v int32) {
	t.Helper()
	status, err := c.WriteNodeValue(context.Background(), n, v)
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, status)
}

// watchCtx is the context of a watch: the deadline only ends a test that
// failed.
func watchCtx(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	cleanup.Register(t, cancel)
	return ctx, cancel
}

// watchWrites watches the nodes a and b and a node that does not exist until
// it has seen their first values and the value 7 the test writes to b.
func watchWrites(t *testing.T, c *opcua.Client, a, b *ua.NodeID, read bool) {
	t.Helper()
	ctx, _ := watchCtx(t)
	gone := ua.NewStringNodeID(a.Namespace(), "gone")
	first := map[int]*ua.DataValue{}
	for v, err := range c.WatchValues(ctx, 20*time.Millisecond, a, b, gone) {
		require.NoError(t, err)
		require.Equal(t, read, v.Read)
		require.Equal(t, []*ua.NodeID{a, b, gone}[v.Index], v.NodeID)
		if first[v.Index] == nil {
			if first[v.Index] = v.Value; len(first) == 3 {
				writeInt32(t, c, b, 7)
			}
			continue
		}
		require.Equal(t, 1, v.Index, "only b changes")
		require.Equal(t, int32(7), v.Value.Value.Value())
		break
	}
	require.Equal(t, int32(0), first[0].Value.Value())
	require.Equal(t, int32(1), first[1].Value.Value())
	require.Equal(t, ua.StatusBadNodeIDUnknown, first[2].Status)
	require.Empty(t, c.SubscriptionIDs(), "no Subscription is left")
}

// TestWatchValuesWithoutSubscriptions: the ConformanceUnit Subscription Client
// Fallback of OPC 10000-7, "The Client shall interoperate with Servers that do
// not support Subscriptions by only using Read Service". The server answers
// every request of the Subscription and MonitoredItem Service Sets with a
// ServiceFault. The client connects, reads, writes and reports the changes of
// values; CreateSubscription is the only request of the two sets it sends,
// once.
func TestWatchValuesWithoutSubscriptions(t *testing.T) {
	t.Parallel()
	for _, status := range []ua.StatusCode{
		ua.StatusBadServiceUnsupported, ua.StatusBadNotImplemented, ua.StatusBadNotSupported,
	} {
		t.Run(fmt.Sprintf("%08x", uint32(status)), func(t *testing.T) {
			t.Parallel()
			srv, url := newScriptedServer(t, withoutSubscriptions(status))
			a, b := addWatchNodes(t, srv)
			counter := &requestCounter{}
			c := connectCovClient(t, url, opcua.WithMetrics(counter))
			watchWrites(t, c, a, b, true)
			require.Equal(t, 1, counter.take("CreateSubscription"))
			for _, s := range []string{
				"CreateMonitoredItems", "ModifyMonitoredItems", "SetMonitoringMode", "SetTriggering", "DeleteMonitoredItems",
				"ModifySubscription", "SetPublishingMode", "Publish", "Republish", "TransferSubscriptions", "DeleteSubscriptions",
			} {
				require.Zero(t, counter.take(s), s)
			}
			require.Greater(t, counter.take("Read"), 1)
		})
	}
}

// TestWatchValuesWithoutSubscriptionsReconnect: the connection to a server
// without Subscriptions is lost. The client connects again, in a session that
// needs no request of the Subscription Service Set, and the watch goes on
// with the errors of the Reads in between.
func TestWatchValuesWithoutSubscriptionsReconnect(t *testing.T) {
	t.Parallel()
	proxy := testutil.NewChaosProxy(t, "", 1)
	srv := startScriptedServer(t, withoutSubscriptions(ua.StatusBadServiceUnsupported),
		server.EndPoint("localhost", proxy.Port()), server.ListenOn("localhost:0"))
	proxy.SetBackend(fmt.Sprintf("localhost:%d", srv.Port()))
	a, _ := addWatchNodes(t, srv)
	var connected atomic.Int32
	c := connectCovClient(t, proxy.EndpointURL(),
		opcua.AutoReconnect(true),
		opcua.ReconnectInterval(10*time.Millisecond),
		opcua.WithConnStateHandler(func(s opcua.ConnState) {
			if s == opcua.Connected {
				connected.Add(1)
			}
		}))
	require.Equal(t, int32(1), connected.Load())

	ctx, _ := watchCtx(t)
	dropped, written := false, false
	for v, err := range c.WatchValues(ctx, 20*time.Millisecond, a) {
		require.NoError(t, ctx.Err())
		switch {
		case err != nil:
			require.True(t, dropped, "%v", err)
		case !dropped:
			dropped = true
			proxy.DropAll()
			// The values have not changed: the test writes a new one when
			// the client is connected again.
			require.Eventually(t, func() bool { return connected.Load() > 1 }, time.Minute, 5*time.Millisecond)
			require.Eventually(t, func() bool {
				status, err := c.WriteNodeValue(ctx, a, int32(9))
				return err == nil && status == ua.StatusOK
			}, time.Minute, 5*time.Millisecond)
			written = true
		default:
			require.True(t, written)
			require.True(t, v.Read)
			require.Equal(t, int32(9), v.Value.Value.Value())
			return
		}
	}
	t.Fatal("the watch ended")
}

// TestWatchValuesSubscription: a server with Subscriptions is not read.
func TestWatchValuesSubscription(t *testing.T) {
	t.Parallel()
	srv, url := testutil.NewTestServer(t)
	a, b := addWatchNodes(t, srv)
	counter := &requestCounter{}
	c := connectCovClient(t, url, opcua.WithMetrics(counter))
	// The first request with more than one operation reads the
	// OperationLimits, once.
	_, err := c.Read(context.Background(), &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{
		{NodeID: a, AttributeID: ua.AttributeIDValue}, {NodeID: b, AttributeID: ua.AttributeIDValue}}})
	require.NoError(t, err)
	counter.take("Read")
	watchWrites(t, c, a, b, false)
	require.Zero(t, counter.take("Read"))
	require.Equal(t, 1, counter.take("CreateSubscription"))
	require.Equal(t, 1, counter.take("DeleteSubscriptions"))
}

// TestWatchValuesWithoutMonitoredItems: a server that creates a Subscription
// but has no MonitoredItem Service Set. The Subscription is deleted.
func TestWatchValuesWithoutMonitoredItems(t *testing.T) {
	t.Parallel()
	srv, url := newScriptedServer(t, map[uint16]server.Handler{
		id.CreateMonitoredItemsRequestEncodingDefaultBinary: refuse(ua.StatusBadServiceUnsupported),
	})
	a, b := addWatchNodes(t, srv)
	counter := &requestCounter{}
	c := connectCovClient(t, url, opcua.WithMetrics(counter))
	watchWrites(t, c, a, b, true)
	require.Equal(t, 1, counter.take("DeleteSubscriptions"))
}

// TestWatchValuesBreak: the consumer stops at any of the values.
func TestWatchValuesBreak(t *testing.T) {
	t.Parallel()
	// stop stops at the first value with the index.
	stop := func(c *opcua.Client, index int, ids ...*ua.NodeID) {
		t.Helper()
		ctx, _ := watchCtx(t)
		for v, err := range c.WatchValues(ctx, 20*time.Millisecond, ids...) {
			require.NoError(t, err)
			if v.Index == index {
				break
			}
		}
		require.NoError(t, ctx.Err())
		require.Empty(t, c.SubscriptionIDs())
	}
	for _, handlers := range []map[uint16]server.Handler{nil, withoutSubscriptions(ua.StatusBadServiceUnsupported)} {
		srv, url := newScriptedServer(t, handlers)
		a, b := addWatchNodes(t, srv)
		gone := ua.NewStringNodeID(a.Namespace(), "gone")
		c := connectCovClient(t, url)
		stop(c, 0, a, b)
		stop(c, 1, a, b)
		stop(c, 0, gone, a)
		stop(c, 1, a, gone)
	}
}

// TestWatchValuesEnds: the errors that end the watch, as its last error.
func TestWatchValuesEnds(t *testing.T) {
	t.Parallel()
	// last returns the last error of the watch and the values before it.
	// each is called for every value.
	last := func(ctx context.Context, c *opcua.Client, each func(), ids ...*ua.NodeID) (n int, last error) {
		t.Helper()
		for _, err := range c.WatchValues(ctx, 0, ids...) {
			if last = err; err == nil {
				n++
				each()
			}
		}
		return n, last
	}
	never := func() { t.Error("a value") }

	t.Run("no nodes", func(t *testing.T) {
		ctx, _ := watchCtx(t)
		c := newCovClient(t, "opc.tcp://localhost:4840")
		_, err := last(ctx, c, never)
		require.ErrorIs(t, err, ua.StatusBadNothingToDo)
	})
	t.Run("too many subscriptions", func(t *testing.T) {
		ctx, _ := watchCtx(t)
		srv, url := newScriptedServer(t, map[uint16]server.Handler{
			id.CreateSubscriptionRequestEncodingDefaultBinary: refuse(ua.StatusBadTooManySubscriptions),
		})
		a, _ := addWatchNodes(t, srv)
		_, err := last(ctx, connectCovClient(t, url), never, a)
		require.ErrorIs(t, err, ua.StatusBadTooManySubscriptions)
	})
	for name, handlers := range map[string]map[uint16]server.Handler{
		"with subscriptions":    nil,
		"without subscriptions": withoutSubscriptions(ua.StatusBadServiceUnsupported),
	} {
		srv, url := newScriptedServer(t, handlers)
		a, _ := addWatchNodes(t, srv)
		t.Run(name+", context", func(t *testing.T) {
			ctx, cancel := watchCtx(t)
			c := connectCovClient(t, url)
			n, err := last(ctx, c, cancel, a)
			require.Equal(t, 1, n)
			require.ErrorIs(t, err, context.Canceled)
			require.Empty(t, c.SubscriptionIDs())
		})
		t.Run(name+", Close", func(t *testing.T) {
			ctx, _ := watchCtx(t)
			c := connectCovClient(t, url)
			n, err := last(ctx, c, func() { require.NoError(t, c.Close(ctx)) }, a)
			require.Equal(t, 1, n)
			require.ErrorIs(t, err, ua.StatusBadConnectionClosed)
		})
	}
}

// TestWatchValuesReadErrors: a Read that fails is yielded and the watch goes
// on; the consumer may stop at it.
func TestWatchValuesReadErrors(t *testing.T) {
	t.Parallel()
	var reads atomic.Int32
	handlers := withoutSubscriptions(ua.StatusBadServiceUnsupported)
	a := ua.NewStringNodeID(1, "a")
	handlers[id.ReadRequestEncodingDefaultBinary] = func(ctx context.Context, sc *uasc.SecureChannel, r ua.Request, reqID uint32) (ua.Response, error) {
		h := readHandler(func(*ua.ReadValueID) *ua.DataValue { return valueDV(int32(5)) })
		if !r.(*ua.ReadRequest).NodesToRead[0].NodeID.Equal(a) {
			return h(ctx, sc, r, reqID)
		}
		switch reads.Add(1) {
		case 1:
			return nil, ua.StatusBadServerTooBusy
		case 2:
			// Another number of results than nodes.
			return &ua.ReadResponse{ResponseHeader: okHeader(r)}, nil
		}
		return h(ctx, sc, r, reqID)
	}
	_, url := newScriptedServer(t, handlers)
	c := connectCovClient(t, url)
	ctx, _ := watchCtx(t)
	var errs []error
	for v, err := range c.WatchValues(ctx, time.Nanosecond, a) {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		require.Equal(t, int32(5), v.Value.Value.Value())
		break
	}
	require.Len(t, errs, 2)
	require.ErrorIs(t, errs[0], ua.StatusBadServerTooBusy)
	require.ErrorIs(t, errs[1], ua.StatusBadUnknownResponse)

	reads.Store(0)
	for _, err := range c.WatchValues(ctx, time.Millisecond, a) {
		require.ErrorIs(t, err, ua.StatusBadServerTooBusy)
		break
	}
	require.Equal(t, int32(1), reads.Load())
}
