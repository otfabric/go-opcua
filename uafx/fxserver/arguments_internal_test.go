// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/di/dimethod"
	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxcm"
)

// TestControlArguments: the handlers of a ControlGroup check the arguments
// the Call service checks before them (OPC 10000-4 §5.12.2.2).
func TestControlArguments(t *testing.T) {
	ctx := context.Background()
	c := &Connections{}
	for name, f := range map[string]func(context.Context, *controlGroup, []*ua.Variant) ([]*ua.Variant, ua.StatusCode){
		"EstablishControl": c.establishControl, "ReassignControl": c.reassignControl,
	} {
		_, sc := f(ctx, nil, nil)
		require.Equal(t, ua.StatusBadArgumentsMissing, sc, name)
		_, sc = f(ctx, nil, []*ua.Variant{ua.MustVariant(int32(1))})
		require.Equal(t, ua.StatusBadInvalidArgument, sc, name)
	}
	_, sc := c.releaseControl(ctx, nil, []*ua.Variant{ua.MustVariant("x")})
	require.Equal(t, ua.StatusBadTooManyArguments, sc)
}

// TestLockMethods: the Methods of a Lock check the arguments of their
// contracts before they act, and pack their status (OPC 10000-100 §7.5 to
// §7.8).
func TestLockMethods(t *testing.T) {
	ctx := context.Background()
	arg := ua.MustVariant("x")
	for _, c := range []struct {
		m   lockMethod
		in  []*ua.Variant
		out methodargs.Input
	}{
		{initLock, []*ua.Variant{arg}, new(dimethod.LockingServicesTypeInitLockOutput)},
		{initLock, []*ua.Variant{{}}, new(dimethod.LockingServicesTypeInitLockOutput)},
		{renewLock, nil, new(dimethod.LockingServicesTypeRenewLockOutput)},
		{exitLock, nil, new(dimethod.LockingServicesTypeExitLockOutput)},
		{breakLock, nil, new(dimethod.LockingServicesTypeBreakLockOutput)},
	} {
		calls, status := 0, ua.StatusOK
		h := c.m.handler(func(context.Context) (int32, ua.StatusCode) { calls++; return lockBusy, status })
		out, sc := h(ctx, nil, nil, c.in)
		require.Equal(t, ua.StatusOK, sc, c.m.Name)
		require.NoError(t, c.out.Unpack(out), c.m.Name)
		require.Equal(t, []*ua.Variant{ua.MustVariant(lockBusy)}, out, c.m.Name)
		_, sc = h(ctx, nil, nil, append(c.in, arg))
		require.Equal(t, ua.StatusBadTooManyArguments, sc, c.m.Name)
		require.Equal(t, 1, calls, c.m.Name)
		status = ua.StatusBadUserAccessDenied
		out, sc = h(ctx, nil, nil, c.in)
		require.Equal(t, status, sc, c.m.Name)
		require.Nil(t, out, c.m.Name)
	}
	h := initLock.handler(func(context.Context) (int32, ua.StatusCode) { panic("called") })
	_, sc := h(ctx, nil, nil, nil)
	require.Equal(t, ua.StatusBadArgumentsMissing, sc)
	_, sc = h(ctx, nil, nil, []*ua.Variant{ua.MustVariant(int32(1))})
	require.Equal(t, ua.StatusBadInvalidArgument, sc)
}

// TestSetLockHandler: a Method of the Lock of a set is called with the set
// of its key, while the ConnectionManager runs and the set exists.
func TestSetLockHandler(t *testing.T) {
	ctx := context.Background()
	key, s := fxcm.SetKey{}, &cmSet{}
	c := &ConnectionManager{stop: make(chan struct{}), sets: map[string]*cmSet{}}
	h := c.setHandler(key, func(_ context.Context, got *cmSet) (int32, ua.StatusCode) {
		require.Same(t, s, got)
		return lockBusy, ua.StatusGood
	})
	_, sc := h(ctx)
	require.Equal(t, ua.StatusBadNodeIDUnknown, sc)
	c.sets[key.String()] = s
	st, sc := h(ctx)
	require.Equal(t, ua.StatusGood, sc)
	require.Equal(t, lockBusy, st)
	close(c.stop)
	_, sc = h(ctx)
	require.Equal(t, ua.StatusBadShutdown, sc)
}
