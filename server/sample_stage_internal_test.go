// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestSamplerStagesApplication: the sampler hands a sample that asks the
// application to the stage of its subscription and goes on with the others
// at once (callback isolation §5.2 rule 13).
func TestSamplerStagesApplication(t *testing.T) {
	old := appcall.Limit
	appcall.Limit = 10 * time.Second
	cleanup.Register(t, func() { appcall.Limit = old })
	f := newSamplerFixture(t)
	cleanup.Register(t, f.sub.closeAuthStage)
	release := make(chan struct{})
	var asked atomic.Int32
	slow := f.node("slow")
	f.ns.AddNode(NewVariableNode(slow, "slow", ValueFunc(func() *ua.DataValue {
		asked.Add(1)
		<-release
		return DataValueFromValue(int32(5))
	})))
	appItem := f.add(1, slow, nil)
	own := f.add(2, f.node("rw_int32"), nil)
	f.svc.Mu.Lock()
	ps := []itemSample{f.svc.beginRead(appItem, time.Now(), true), f.svc.beginRead(own, time.Now(), true)}
	f.svc.Mu.Unlock()
	start := time.Now()
	f.svc.takeSamples(f.svc.stageSamples(ps), "sampling")
	require.Less(t, time.Since(start), 5*time.Second, "the sampler did not wait")
	require.Equal(t, []any{int32(42)}, f.queued(own))
	require.Eventually(t, func() bool { return asked.Load() == 1 }, 5*time.Second, time.Millisecond)
	close(release)
	require.Eventually(t, func() bool { return len(f.queued(appItem)) == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, []any{int32(5)}, f.queued(appItem))

	// A deleted subscription refuses: the item is sampled again later.
	f.sub.closeAuthStage()
	f.svc.Mu.Lock()
	p := f.svc.beginRead(appItem, time.Now(), true)
	f.svc.Mu.Unlock()
	require.Empty(t, f.svc.stageSamples([]itemSample{p}))
	f.svc.Mu.Lock()
	require.Zero(t, appItem.reading)
	require.Contains(t, f.svc.due, appItem.ID)
	f.svc.Mu.Unlock()
}

// TestAsksApplication: what the sampler takes itself and what it stages.
func TestAsksApplication(t *testing.T) {
	f := newSamplerFixture(t)
	cleanup.Register(t, func() { f.srv.closeDataCalls(t.Context()) })
	ts := newTestSpace()
	idx := f.srv.AddNamespace(ts)
	item := func(nid *ua.NodeID) *MonitoredItem {
		return &MonitoredItem{Req: &ua.MonitoredItemCreateRequest{ItemToMonitor: &ua.ReadValueID{NodeID: nid}}}
	}
	require.False(t, f.svc.asksApplication(item(nil)))
	require.False(t, f.svc.asksApplication(item(ua.NewStringNodeID(9999, "x"))), "no such namespace")
	require.True(t, f.svc.asksApplication(item(ua.NewStringNodeID(uint16(idx), "x"))), "a NameSpace of the application")
	require.False(t, f.svc.asksApplication(item(f.node("rw_int32"))))
	require.False(t, f.svc.asksApplication(item(f.node("none"))))
	fn := f.node("fn")
	f.ns.AddNode(NewVariableNode(fn, "fn", ValueFunc(func() *ua.DataValue { return nil })))
	require.True(t, f.svc.asksApplication(item(fn)), "a value function of the application")
}

// TestStagesAfterClose: between Close and Start the executors refuse; a
// stage made for a deleted subscription refuses.
func TestStagesAfterClose(t *testing.T) {
	f := newSamplerFixture(t)
	f.srv.callsClosed.Store(true)
	o := f.srv.callbacks().Do(t.Context(), callback.Data, "x", "", func(context.Context) error { return nil })
	require.Equal(t, callback.Closed, o.Kind)
	f.srv.callsClosed.Store(false)

	f.sub.closeAuthStage()
	slow := f.node("closed")
	f.ns.AddNode(NewVariableNode(slow, "closed", ValueFunc(func() *ua.DataValue { return nil })))
	item := f.add(1, slow, nil)
	f.svc.Mu.Lock()
	p := f.svc.beginRead(item, time.Now(), true)
	f.svc.Mu.Unlock()
	require.Empty(t, f.svc.stageSamples([]itemSample{p}), "the stage of a deleted subscription refuses")
}
