// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestSerialMethodReservation: the reservation of a serial Method is the
// Method's, kept while a replaced handler still runs, and released when the
// handler returned, also by a panic. Other kinds of Method take none.
func TestSerialMethodReservation(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, &decisionController{})
	obj, m := ns.Objects().ID(), ns.AddNewVariableStringNode("serial", int32(0)).ID()
	key := methodKey(obj, m)
	ok := func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		return nil, ua.StatusOK
	}
	s.RegisterSerialMethod(obj, m, ok)

	_, kind, release, st := s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusOK, st)
	require.Equal(t, methodSerial, kind)
	_, _, _, st = s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusBadTooManyOperations, st, "a second call while the handler runs")
	s.RegisterSerialMethod(obj, m, ok)
	_, _, _, st = s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusBadTooManyOperations, st, "the replaced handler still runs")
	release()

	// A handler that panics releases the reservation.
	s.RegisterSerialMethod(obj, m, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		panic("handler")
	})
	svc := &MethodService{srv: s}
	require.Panics(t, func() { svc.callMethod(context.Background(), &ua.CallMethodRequest{ObjectID: obj, MethodID: m}) })
	s.RegisterSerialMethod(obj, m, ok)
	require.Equal(t, ua.StatusOK, svc.callMethod(context.Background(), &ua.CallMethodRequest{ObjectID: obj, MethodID: m}).StatusCode)

	for _, reg := range []func(*ua.NodeID, *ua.NodeID, MethodHandler){s.RegisterMethod, s.registerModuleMethod} {
		reg(obj, m, ok)
		_, _, _, st = s.admitCall(key, &decisionBinding{})
		require.Equal(t, ua.StatusOK, st)
		_, _, _, st = s.admitCall(key, &decisionBinding{})
		require.Equal(t, ua.StatusOK, st, "no reservation")
	}
	// Unregistered while its handler runs: the reservation stays until the
	// handler returned, also for a handler registered again meanwhile.
	s.RegisterSerialMethod(obj, m, ok)
	_, _, release, st = s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusOK, st)
	s.mu.Lock()
	s.unregisterKeyLocked(key)
	_, kept := s.methodKinds[key]
	s.mu.Unlock()
	require.False(t, kept, "an unregistered Method keeps no kind")
	_, _, _, st = s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusBadMethodInvalid, st)
	s.RegisterSerialMethod(obj, m, ok)
	_, _, _, st = s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusBadTooManyOperations, st)
	release()
	_, _, release, st = s.admitCall(key, &decisionBinding{})
	require.Equal(t, ua.StatusOK, st)
	release()

	// A handler replaced after the decision is not called.
	b := s.bindCall(nil, obj, m)
	s.RegisterSerialMethod(obj, m, ok)
	_, _, _, st = s.admitCall(key, &b)
	require.Equal(t, ua.StatusBadUserAccessDenied, st)
}

// TestAuditedMethodRefusedWhileRunning: a call of a Method of
// RegisterAuditedMethod while one runs is refused with Bad_TooManyOperations
// and reported as a refused call.
func TestAuditedMethodRefusedWhileRunning(t *testing.T) {
	s, ns, _, _, _ := decisionServer(t, &decisionController{})
	obj, m := ns.Objects().ID(), ns.AddNewVariableStringNode("audited", int32(0)).ID()
	entered, release := make(chan struct{}), make(chan struct{})
	s.RegisterAuditedMethod(obj, m, func(context.Context, *ua.NodeID, *ua.NodeID, []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		close(entered)
		<-release
		return nil, ua.StatusOK
	}, nil)
	var refused []ua.StatusCode
	s.AuditRefusedCalls(obj, m, func(_ context.Context, _, _ *ua.NodeID, _ []*ua.Variant, sc ua.StatusCode) {
		refused = append(refused, sc)
	})
	svc := &MethodService{srv: s}
	done := make(chan ua.StatusCode, 1)
	go func() {
		done <- svc.callMethod(context.Background(), &ua.CallMethodRequest{ObjectID: obj, MethodID: m}).StatusCode
	}()
	<-entered
	require.Equal(t, ua.StatusBadTooManyOperations, svc.callMethod(context.Background(), &ua.CallMethodRequest{ObjectID: obj, MethodID: m}).StatusCode)
	close(release)
	require.Equal(t, ua.StatusOK, <-done)
	require.Equal(t, []ua.StatusCode{ua.StatusBadTooManyOperations}, refused)
}
