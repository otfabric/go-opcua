// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// TestCallWait: a call of the connection Methods waits for another one at
// most CallWait (Bad_ServerTooBusy, ErrBusy) or until its context ends
// (Bad_Timeout); the monitor and the end of a session do not wait, and
// Close goes on without it (ErrBusy).
func TestCallWait(t *testing.T) {
	t.Parallel()
	f := newControlFX(t, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}, CallWait: 50 * time.Millisecond})
	a, b := f.client(t, appA), f.client(t, appB)
	l := uint32(controlID + restrictLock)
	require.Equal(t, int32(0), f.lockStatus(t, b, l, l+lockInit, ""))

	release := fxserver.HoldCall(f.conns)
	require.Equal(t, ua.StatusBadServerTooBusy, f.callStatus(t, f.persistentRequest("Q")))
	_, _, err := uafx.CloseConnections(context.Background(), f.c, f.id(ctlID), nil, true)
	require.ErrorIs(t, err, ua.StatusBadServerTooBusy)
	_, sc := f.call(t, a, l, l+lockInit, "")
	require.Equal(t, ua.StatusBadServerTooBusy, sc)
	_, sc = f.call(t, a, controlID, controlID+establishCtl, "")
	require.Equal(t, ua.StatusBadServerTooBusy, sc)
	_, _, err = f.storeVars(t, motionCfgID, gainID)
	require.ErrorIs(t, err, ua.StatusBadServerTooBusy)
	require.ErrorIs(t, f.conns.Discard(context.Background(), "q/x"), fxserver.ErrBusy)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, f.conns.RetryRestore(ended, "q/x"), context.Canceled)
	require.Equal(t, ua.StatusBadTimeout, fxserver.LockCall(ended, f.conns))

	// The end of B's session does not wait: its Lock goes after the call.
	require.NoError(t, b.Close(context.Background()))
	time.Sleep(100 * time.Millisecond)
	locked, _, _ := f.lockProps(t, l)
	require.True(t, locked, "released before the call returned")
	// A waiter gets the lock when the call returns.
	fxserver.SetCallWait(f.conns, 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- f.conns.Discard(context.Background(), "q/x") }()
	time.Sleep(20 * time.Millisecond)
	release()
	require.ErrorContains(t, <-done, "no quarantined record")
	require.Eventually(t, func() bool { locked, _, _ := f.lockProps(t, l); return !locked }, 5*time.Second, 5*time.Millisecond)

	// Close does not wait for a call that does not return.
	fxserver.SetCallWait(f.conns, 50*time.Millisecond)
	c := f.client(t, appB)
	require.Equal(t, int32(0), f.lockStatus(t, c, l, l+lockInit, ""))
	release = fxserver.HoldCall(f.conns)
	defer release()
	require.NoError(t, c.Close(context.Background()))
	require.ErrorIs(t, f.conns.Close(), fxserver.ErrBusy)
	require.ErrorIs(t, f.conns.Close(), fxserver.ErrBusy, "every time")
}

// TestCallWaitMonitor: the monitor does not wait for a call in progress;
// it closes an endpoint whose CleanupTimeout expired after it.
func TestCallWaitMonitor(t *testing.T) {
	t.Parallel()
	f := newFX(t, fxserver.ConnectionOptions{})
	var once sync.Once
	held := make(chan func(), 1)
	fxserver.SetBeforeExpire(f.conns, func() { once.Do(func() { held <- fxserver.HoldCall(f.conns) }) })
	ep := f.operational(t, "Live", 50)
	require.NoError(t, f.srv.PubSub().Disable(f.lookup(t, pubsub.KindDataSetWriter, pubConn, wgName, writerName)))
	release := <-held
	time.Sleep(300 * time.Millisecond) // monitor rounds
	_, ok := f.conns.Status(ep)
	require.True(t, ok, "closed while a call ran")
	release()
	require.Eventually(t, func() bool { _, ok := f.conns.Status(ep); return !ok }, 5*time.Second, 5*time.Millisecond)
}

// TestStoreWriteWait: a write of the store waits for another one at most
// StoreTimeout; then it is not made (Bad_ResourceUnavailable, ErrBusy).
// The readers do not wait for it.
func TestStoreWriteWait(t *testing.T) {
	t.Parallel()
	f := newFX(t, fxserver.ConnectionOptions{Store: &fxstore.MemoryStore{}, StoreTimeout: 50 * time.Millisecond})
	release := fxserver.HoldStoreWrite(f.conns)
	er := f.establish(t, withoutConfiguration(f.persistentRequest("Q")))
	require.Equal(t, ua.StatusBadResourceUnavailable, er.ConnectionEndpointConfigurationResults[0].ConnectionEndpointResult)
	release()
	ep := f.persistent(t, "P")
	records := f.conns.Persistence().Records

	release = fxserver.HoldStoreWrite(f.conns)
	require.Equal(t, records, f.conns.Persistence().Records)
	_, res := f.close(t, false, ep)
	require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable}, res)
	_, res = f.close(t, true, ep)
	require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable}, res)
	_, vr, err := f.storeVars(t, motionCfgID, gainID)
	require.NoError(t, err)
	require.Equal(t, []ua.StatusCode{ua.StatusBadResourceUnavailable}, vr)
	_, _, err = f.clearVars(t, motionCfgID, gainID)
	require.ErrorIs(t, err, ua.StatusBadResourceUnavailable)
	require.ErrorIs(t, f.conns.Discard(context.Background(), "q/x"), fxstore.ErrBusy)
	// A PubSub change of another mechanism to a persisted component is
	// refused: its record cannot be written.
	w := f.lookup(t, pubsub.KindDataSetWriter, pubConn, wgName, writerName)
	err = f.srv.ChangePubSubConfiguration(func(rt *pubsub.PubSub) error { return rt.RemoveDataSetWriter(w) })
	require.ErrorIs(t, err, ua.StatusBadResourceUnavailable)
	time.Sleep(300 * time.Millisecond) // monitor rounds: settle does not wait
	// A write gets the gate when the one in progress ends.
	fxserver.SetStoreTimeout(f.conns, 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- f.conns.Discard(context.Background(), "q/x") }()
	time.Sleep(20 * time.Millisecond)
	release()
	require.ErrorContains(t, <-done, "no quarantined record")
	require.Equal(t, records, f.conns.Persistence().Records, "nothing written")

	// The records of a close that do not encode: nothing changes.
	fxserver.SetBatchFault(f.conns, errors.New("fault"))
	_, res = f.close(t, false, ep)
	assert.Equal(t, []ua.StatusCode{ua.StatusBadInternalError}, res)
	_, res = f.close(t, true, ep)
	assert.Equal(t, []ua.StatusCode{ua.StatusBadInternalError}, res)
	fxserver.SetBatchFault(f.conns, nil)
	sc, res := f.close(t, true, ep)
	require.Equal(t, ua.StatusOK, sc, "%v", res)
}

// TestRetryRestoreNotCommittedNoStall: a RetryRestore whose write does not
// commit undoes the restore without the gate of the writes held: the hook
// of the PubSub change of the undo does not wait StoreTimeout for it.
func TestRetryRestoreNotCommittedNoStall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := &fxstore.MemoryStore{}
	f := newFX(t, fxserver.ConnectionOptions{Store: mem})
	f.persistent(t, "P")
	udp := f.udp
	f.stop(t)
	conflict := func(srv *server.Server) (fxserver.Namespaces, uint16, error) {
		ns, idx, err := fxtest.PrepareConnections(srv)
		if err == nil {
			_, err = srv.PubSub().AddConnection(pubsub.UDPConnection(pubConn, udp, uint16(99)))
		}
		return ns, idx, err
	}
	store := storetest.NewFaulty(mem)
	f = newFXWith(t, conflict, fxserver.ConnectionOptions{Store: store, StoreTimeout: 5 * time.Second})
	q := f.conns.Quarantined()
	require.Len(t, q, 1)
	conn, ok := f.srv.PubSub().Lookup(pubsub.KindConnection, pubsub.Root, pubConn)
	require.True(t, ok)
	require.NoError(t, f.srv.PubSub().RemoveConnection(conn))
	store.FailApply(storetest.FailNotCommitted)
	start := time.Now()
	require.ErrorContains(t, f.conns.RetryRestore(ctx, q[0].ID), "not committed")
	require.Less(t, time.Since(start), 2*time.Second, "the undo waited for the gate")
	require.Len(t, f.conns.Quarantined(), 1)
}
