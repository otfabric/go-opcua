// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/testutil"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/internal/testutil/fxtest"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxcm"
	"github.com/otfabric/go-opcua/uafx/fxserver"
	"github.com/otfabric/go-opcua/uafx/fxstore"
	"github.com/otfabric/go-opcua/uafx/fxstore/storetest"
)

// readLog reads the whole log with GetRecords.
func readLog(t *testing.T, c *opcua.Client, l *fxserver.Log) []*ua.LogRecord {
	t.Helper()
	recs, err := uafx.ReadLog(context.Background(), c, l.Node(), uafx.GetRecordsRequest{RequestMask: ^ua.LogRecordMask(0)})
	require.NoError(t, err)
	return recs
}

// TestAutomationComponentLogStore: the records of an AutomationComponentLog
// survive a restart (OPC 10000-26 §5.1; UAFX AutomationComponent Logging
// Facet, LogObject Persistent Storage): a client reads the same ones, in
// order, with the TraceContext and AdditionalData.
func TestAutomationComponentLogStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	opts := fxserver.ConnectionOptions{Log: &fxserver.LogOptions{Store: &fxstore.MemoryStore{}}}
	f := newFX(t, opts)
	trace := ua.NewGUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")
	res, err := uafx.EstablishConnections(opcua.WithSpanContext(ctx, &ua.SpanContextDataType{TraceID: trace, SpanID: 7}), f.c, f.id(ctlID), f.fullRequest("Logged"))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Status)
	require.Equal(t, ua.StatusBadInvalidArgument, f.callStatus(t, &uafx.EstablishConnectionsRequest{}))
	before := readLog(t, f.c, f.conns.Log(f.id(ctlID)))
	require.Len(t, before, 2)

	f = f.restart(t, opts) // Close writes what is pending
	l := f.conns.Log(f.id(ctlID))
	assert.Equal(t, fxserver.LogStoreStatus{}, l.StoreStatus())
	assert.Equal(t, before, readLog(t, f.c, l))
	require.Equal(t, ua.StatusBadInvalidArgument, f.callStatus(t, &uafx.EstablishConnectionsRequest{}))
	recs := readLog(t, f.c, l)
	require.Len(t, recs, 3)
	assert.Equal(t, before, recs[:2])
}

// TestLogStoreFailureObservable: while the Store of the log takes nothing,
// EstablishConnections and CloseConnections succeed; the failure is in
// OnStoreError and StoreStatus, and the records are written when the Store
// works again.
func TestLogStoreFailureObservable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := &fxstore.MemoryStore{}
	store := storetest.NewFaulty(mem)
	var reported atomic.Int32
	opts := fxserver.ConnectionOptions{Log: &fxserver.LogOptions{Store: store, OnStoreError: func(err error) {
		assert.ErrorIs(t, err, fxserver.ErrLog)
		assert.ErrorIs(t, err, storetest.ErrInjected)
		reported.Add(1)
	}}}
	f := newFX(t, opts)
	store.FailApply(storetest.FailNotCommitted, storetest.FailLost)
	res, err := uafx.EstablishConnections(ctx, f.c, f.id(ctlID), f.fullRequest("Logged"))
	require.NoError(t, err)
	require.Equal(t, ua.StatusOK, res.Status)
	sc, _ := f.close(t, false, res.ConnectionEndpointConfigurationResults[0].ConnectionEndpointID)
	require.Equal(t, ua.StatusOK, sc)
	l := f.conns.Log(f.id(ctlID))
	require.NoError(t, l.Flush(ctx))
	assert.Equal(t, fxserver.LogStoreStatus{Failures: 2}, l.StoreStatus())
	assert.Equal(t, int32(2), reported.Load())
	before := readLog(t, f.c, l)
	opts.Log.Store = mem
	f = f.restart(t, opts)
	assert.Equal(t, before, readLog(t, f.c, f.conns.Log(f.id(ctlID))))
}

// TestConnectionManagerLogStore: the records of the ConnectionManagerLog
// survive a restart (UAFX ConnectionManager Logging Facet, LogObject
// Persistent Storage).
func TestConnectionManagerLogStore(t *testing.T) {
	t.Parallel()
	opts := fxserver.ConnectionManagerOptions{Editable: true, Log: &fxserver.LogOptions{Store: &fxstore.MemoryStore{}}}
	f := newCMFX(t, opts)
	editor := f.client(t, "urn:test:editor", true)
	_, _, err := uafx.EditConnectionConfigurationSets(context.Background(), editor, uafx.StartEditing, []*ua.NodeID{f.set})
	require.NoError(t, err)
	require.NotEmpty(t, find(f.cm.Log(), "ConnectionManager/EditConnection StartEditing"))
	before := readLog(t, f.c, f.cm.Log())
	require.NoError(t, f.cm.Close())
	require.NoError(t, f.cm.Log().Flush(context.Background()))

	f = newCMFX(t, opts)
	recs := readLog(t, f.c, f.cm.Log())
	require.GreaterOrEqual(t, len(recs), len(before))
	assert.Equal(t, before, recs[:len(before)])
}

// TestLogStoreErrors: a Store that is also that of the connections or of the
// Manager, and one that does not load, fail the start.
func TestLogStoreErrors(t *testing.T) {
	t.Parallel()
	mem := &fxstore.MemoryStore{}
	srv := newServer(t, testutil.AdminRoles(), server.WithPubSub(nil))
	ns, _, err := fxtest.PrepareConnections(srv)
	require.NoError(t, err)
	_, err = fxserver.EnableConnections(srv, ns, fxserver.ConnectionOptions{Store: mem, Log: &fxserver.LogOptions{Store: mem}})
	require.ErrorIs(t, err, fxserver.ErrLog)
	require.ErrorIs(t, err, fxserver.ErrConnections)
	bad := storetest.NewFaulty(mem)
	bad.FailLoads(1)
	_, err = fxserver.EnableConnections(srv, ns, fxserver.ConnectionOptions{Log: &fxserver.LogOptions{Store: bad}})
	require.ErrorIs(t, err, storetest.ErrInjected)

	m, err := fxcm.New(fxcm.Options{Dialer: offlineDialer{}, ApplicationURI: "urn:test:cm", TraceCalls: true, Store: mem, Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = m.Close() })
	srv = newServer(t)
	ns, err = fxserver.AddModel(srv, fxserver.ModelCM)
	require.NoError(t, err)
	_, err = fxserver.EnableConnectionManager(srv, ns, fxserver.ConnectionManagerOptions{Manager: m, Log: &fxserver.LogOptions{Store: mem}})
	require.ErrorIs(t, err, fxserver.ErrLog)
	require.ErrorIs(t, err, fxserver.ErrConnectionManager)
}
