// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// appAccess is an AccessController of an application.
type appAccess struct {
	DefaultAccessController
	check func()
}

func (a appAccess) CheckRead(context.Context, *Session, *ua.NodeID) ua.StatusCode {
	a.check()
	return ua.StatusOK
}

// TestReadLock: a Read keeps the lock of its request while it reads the
// values of the server and stored ones, so that values another session
// changes together are read together, and releases it for the value function
// and the AccessController of the application.
func TestReadLock(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var srv *Server
	// free blocks, and the Read times out, unless the lock is free.
	free := func() {
		srv.serviceMu.Lock()
		defer srv.serviceMu.Unlock()
	}
	ss := newSessionsServer(t, WithAccessController(appAccess{check: free}))
	srv = ss.srv
	held := false
	value := func() *ua.DataValue {
		if held = !srv.serviceMu.TryLock(); !held {
			srv.serviceMu.Unlock()
		}
		return DataValueFromValue(int32(1))
	}
	ns := ss.obj.ns.(*NodeNameSpace)
	variable := func(name string) *Node {
		n := NewVariableNode(ua.NewStringNodeID(ns.ID(), name), name, ValueFunc(value))
		return n
	}
	own := variable("own").serverValue()
	ns.AddNode(own)
	app := variable("app")
	ns.AddNode(app)
	appSet := NewVariableNode(ua.NewStringNodeID(ns.ID(), "appSet"), "appSet", int32(0))
	require.False(t, appSet.appValue(), "a stored value")
	appSet.SetValueFunc(value)
	ns.AddNode(appSet)

	c := ss.connect(t, ctx)
	for _, attr := range []ua.AttributeID{ua.AttributeIDValue, ua.AttributeIDDataType} {
		for _, tc := range []struct {
			n    *Node
			held bool
		}{{own, true}, {app, false}, {appSet, false}} {
			held = !tc.held
			res, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: tc.n.ID(), AttributeID: attr}}})
			require.NoError(t, err)
			require.Equal(t, ua.StatusOK, res.Results[0].Status)
			if attr == ua.AttributeIDValue || tc.n == own || tc.n == app {
				require.Equal(t, tc.held, held, "%v attribute %v", tc.n.ID(), attr)
			}
		}
	}

	require.True(t, app.appValue())
	require.NoError(t, appSet.SetAttribute(ua.AttributeIDValue, DataValueFromValue(int32(2))))
	require.False(t, appSet.appValue(), "stored again")
	appSet.SetValueFunc(nil)
	require.False(t, appSet.appValue())
	require.True(t, ss.obj.AddVariable(app).appValue(), "the copy has the function of the original")
	require.False(t, srv.Node(ua.NewNumericNodeID(0, id.ServerServerStatusState)).appValue())
}

// TestSample_SpacedByRead: the sampling interval separates the times at which
// the values of an item are read, however late after its begin a sample is
// read, and an item is not read twice at once.
func TestSample_SpacedByRead(t *testing.T) {
	f := newSamplerFixture(t)
	nodeID := f.node("slow")
	entered, release := make(chan struct{}, 4), make(chan struct{})
	f.ns.AddNode(NewVariableNode(nodeID, "slow", ValueFunc(func() *ua.DataValue {
		entered <- struct{}{}
		<-release
		return DataValueFromValue(int32(1))
	})))
	item := f.add(1, nodeID, nil)
	f.svc.Mu.Lock()
	item.samplingInterval = time.Hour
	item.lastSampled = time.Now().Add(-2 * time.Hour)
	f.svc.Mu.Unlock()

	// The read of a sample that began long ago.
	f.svc.Mu.Lock()
	p := f.svc.beginRead(item, time.Now().Add(-90*time.Minute), false)
	f.svc.Mu.Unlock()
	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); f.svc.takeSample(p) }()
	<-entered

	// A change and a due sample during the read wait for the next interval.
	f.srv.ChangeNotification(nodeID)
	f.svc.Mu.Lock()
	require.True(t, item.resample)
	item.resample = false
	f.svc.deferSample(item, time.Now().Add(-time.Second))
	f.svc.Mu.Unlock()
	f.svc.runSampler()
	f.svc.Mu.Lock()
	require.True(t, item.resample)
	require.Equal(t, 1, item.reading)
	f.svc.Mu.Unlock()

	close(release)
	<-done
	require.Empty(t, entered, "read once")
	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	require.Zero(t, item.reading)
	require.False(t, item.resample)
	require.False(t, item.lastSampled.Before(start), "counted from the read")
	require.Equal(t, item.lastSampled.Add(time.Hour), item.sampleDue)
	require.Contains(t, f.svc.due, item.ID)
}

// TestSample_PanicLeavesNoRead: a value function that panics in
// ChangeNotification does not leave items of the node marked as being read.
func TestSample_PanicLeavesNoRead(t *testing.T) {
	f := newSamplerFixture(t)
	nodeID := f.node("panics")
	boom := true
	f.ns.AddNode(NewVariableNode(nodeID, "panics", ValueFunc(func() *ua.DataValue {
		if boom {
			panic("boom")
		}
		return DataValueFromValue(int32(1))
	})))
	first, second := f.add(1, nodeID, nil), f.add(2, nodeID, nil)
	require.PanicsWithValue(t, "boom", func() { f.srv.ChangeNotification(nodeID) })
	f.svc.Mu.Lock()
	require.Zero(t, first.reading)
	require.Zero(t, second.reading)
	f.svc.Mu.Unlock()

	boom = false
	f.srv.ChangeNotification(nodeID)
	require.Len(t, f.queued(first), 1)
	require.Len(t, f.queued(second), 1)
}

// TestSample_StampedWhenRead: the ServerTimestamp of a sample is the time its
// value was read, however long the server then waits to queue it.
func TestSample_StampedWhenRead(t *testing.T) {
	f := newSamplerFixture(t)
	nodeID := f.node("stamped")
	read := make(chan struct{})
	f.ns.AddNode(NewVariableNode(nodeID, "stamped", ValueFunc(func() *ua.DataValue {
		close(read)
		return &ua.DataValue{EncodingMask: ua.DataValueValue, Value: ua.MustVariant(int32(1))}
	})))
	item := f.add(1, nodeID, func(mi *MonitoredItem) { mi.timestampsToReturn = ua.TimestampsToReturnServer })
	f.svc.Mu.Lock()
	p := f.svc.beginRead(item, time.Now(), true)
	f.svc.Mu.Unlock()

	f.svc.Mu.Lock() // the lock the sample needs to be queued
	done := make(chan struct{})
	go func() { defer close(done); f.svc.takeSample(p) }()
	<-read
	time.Sleep(50 * time.Millisecond) // the read is over
	late := time.Now()
	time.Sleep(time.Millisecond)
	f.svc.Mu.Unlock()
	<-done

	f.svc.Mu.Lock()
	defer f.svc.Mu.Unlock()
	require.Len(t, item.queue, 1)
	dv := item.queue[0].Value
	require.NotZero(t, dv.EncodingMask&ua.DataValueServerTimestamp)
	require.True(t, dv.ServerTimestamp.Before(late), "stamped %v after the read", dv.ServerTimestamp.Sub(late))
}
