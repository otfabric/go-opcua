// SPDX-License-Identifier: MIT

package opcua_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/testport"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// startNamespaces starts a server on port with the namespaces uris in this
// order, each with the variable "x", whose value is the URI.
func startNamespaces(t *testing.T, port int, uris ...string) *server.Server {
	t.Helper()
	srv, err := server.New(server.InsecureNoSecurity(), server.EnableAuthMode(ua.UserTokenTypeAnonymous), server.EndPoint("localhost", port))
	require.NoError(t, err)
	for _, uri := range uris {
		ns := server.NewNodeNameSpace(srv, uri)
		ns.Objects().AddRef(ns.AddNewVariableStringNode("x", uri), 47, true)
	}
	require.NoError(t, srv.Start(context.Background()))
	cleanup.Register(t, func() { _ = srv.Close() })
	return srv
}

// A server that restarts with its namespaces in another order: the
// Subscription goes on with the same nodes, those of the namespaces (OPC
// 10000-5 §6.3.1, the ConformanceUnit Session Client Renew NodeIds).
//
// Regression: the items were created on the nodes of the namespaces that took
// the indexes, and their values were reported for the wrong node.
func TestReconnect_MovedNamespaces(t *testing.T) {
	t.Parallel()
	const a, b = "urn:test:moved:a", "urn:test:moved:b"
	port := testport.TCP(t)
	srv := startNamespaces(t, port, a, b)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	recovered := make(chan opcua.SubscriptionRecoveryEvent, 16)
	c, err := opcua.NewClient(fmt.Sprintf("opc.tcp://localhost:%d", port), opcua.InsecureNoSecurity(),
		opcua.AutoReconnect(true), opcua.ReconnectInterval(50*time.Millisecond),
		opcua.WithSubscriptionRecoveryHandler(func(ev opcua.SubscriptionRecoveryEvent) { recovered <- ev }))
	require.NoError(t, err)
	require.NoError(t, c.Connect(ctx))
	cleanup.Register(t, func() { _ = c.Close(context.Background()) })

	notify := make(chan *opcua.PublishNotificationData, 256)
	sub, err := c.Subscribe(ctx, &opcua.SubscriptionParameters{Interval: 50 * time.Millisecond}, notify)
	require.NoError(t, err)
	var items []*ua.MonitoredItemCreateRequest
	for handle, uri := range []string{a, b} {
		ns, err := c.FindNamespace(ctx, uri)
		require.NoError(t, err)
		items = append(items, opcua.NewMonitoredItemCreateRequestWithDefaults(ua.NewStringNodeID(ns, "x"), ua.AttributeIDValue, uint32(handle)))
	}
	_, err = sub.Monitor(ctx, ua.TimestampsToReturnBoth, items...)
	require.NoError(t, err)

	// values waits for the first values of both items.
	values := func() [2]any {
		t.Helper()
		var got [2]any
		for got[0] == nil || got[1] == nil {
			select {
			case d := <-notify:
				if n, ok := d.Value.(*ua.DataChangeNotification); ok {
					for _, it := range n.MonitoredItems {
						got[it.ClientHandle] = it.Value.Value.Value()
					}
				}
			case <-ctx.Done():
				t.Fatal("no values")
			}
		}
		return got
	}
	require.Equal(t, [2]any{a, b}, values())

	for _, order := range [][]string{{b, a}, {"urn:test:moved:c", a, b}} {
		require.NoError(t, srv.Close())
		srv = startNamespaces(t, port, order...)
		select {
		case ev := <-recovered:
			require.Equal(t, opcua.SubscriptionRecoveryRecreated, ev.Outcome)
		case <-ctx.Done():
			t.Fatal("not recovered")
		}
		require.Equal(t, [2]any{a, b}, values(), "%v", order)
	}
}
