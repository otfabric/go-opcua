// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/hex"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// TestTrustListOffLocks: Load, Authorize and Update of a TrustList run without
// its lock (design §8.4). A change runs alone, Opens run together, and a call
// that finds the TrustList reserved against it fails with
// Bad_TooManyOperations; a change that panics ends its reservation.
func TestTrustListOffLocks(t *testing.T) {
	p := pushPKI(t)
	store := &tlStore{tl: &ua.TrustListDataType{}}
	var tl *TrustListObject
	var held atomic.Bool
	check := func() {
		if tl.mu.TryLock() {
			tl.mu.Unlock()
		} else {
			held.Store(true)
		}
	}
	var inLoad, inUpdate atomic.Pointer[func()]
	s, obj := newTrustListServer(t, TrustListConfig{
		Load: func() *ua.TrustListDataType {
			check()
			if f := inLoad.Load(); f != nil {
				(*f)()
			}
			return store.load()
		},
		Update: func(ctx context.Context, c *MethodCaller, d *ua.TrustListDataType) ua.StatusCode {
			check()
			if f := inUpdate.Load(); f != nil {
				(*f)()
			}
			return store.update(ctx, c, d)
		},
		Authorize: func(context.Context, *MethodCaller, string, bool) ua.StatusCode {
			check()
			return ua.StatusOK
		},
		MaxSize: 64 << 10,
	})
	tl = obj
	ctx, _ := adminCtx(s)
	other, _ := adminCtx(s)

	// During a change: no other change and no Open.
	during := func(f func()) *func() {
		once := atomic.Bool{}
		g := func() {
			if once.CompareAndSwap(false, true) {
				f()
			}
		}
		return &g
	}
	inUpdate.Store(during(func() {
		_, sc := tlCall(t, s, other, mAdd, p.StrangerCert, true)
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
		_, sc = tlCall(t, s, other, mRemove, "00", true)
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
		_, sc = tlCall(t, s, other, mCloseUpd, uint32(1))
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
		_, sc = tlCall(t, s, other, mOpen, byte(fileModeRead))
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
		_, sc = tlCall(t, s, other, mOpenMasks, uint32(ua.TrustListMasksAll))
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
	}))
	_, sc := tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)
	inUpdate.Store(nil)

	// During an Open: another Open, but no change.
	inLoad.Store(during(func() {
		out, sc := tlCall(t, s, other, mOpenMasks, uint32(ua.TrustListMasksAll))
		require.Equal(t, ua.StatusOK, sc)
		_, sc = tlCall(t, s, other, mClose, out[0].Value().(uint32))
		require.Equal(t, ua.StatusOK, sc)
		out, sc = tlCall(t, s, other, mOpen, byte(fileModeRead))
		require.Equal(t, ua.StatusOK, sc)
		_, sc = tlCall(t, s, other, mClose, out[0].Value().(uint32))
		require.Equal(t, ua.StatusOK, sc)
		_, sc = tlCall(t, s, other, mAdd, p.StrangerCert, true)
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
	}))
	out, sc := tlCall(t, s, ctx, mOpenMasks, uint32(ua.TrustListMasksAll))
	require.Equal(t, ua.StatusOK, sc)
	inLoad.Store(nil)
	_, sc = tlCall(t, s, ctx, mClose, out[0].Value().(uint32))
	require.Equal(t, ua.StatusOK, sc)

	// CloseAndUpdate is a change.
	out, sc = tlCall(t, s, ctx, mOpen, byte(fileModeWrite|fileModeEraseExisting))
	require.Equal(t, ua.StatusOK, sc)
	h := out[0].Value().(uint32)
	_, sc = tlCall(t, s, ctx, mWrite, h, encodeTL(t, &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksTrustedCertificates), TrustedCertificates: [][]byte{p.StrangerCert}}))
	require.Equal(t, ua.StatusOK, sc)
	inUpdate.Store(during(func() {
		_, sc := tlCall(t, s, other, mRemove, "00", true)
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
		_, sc = tlCall(t, s, other, mOpenMasks, uint32(ua.TrustListMasksAll))
		require.Equal(t, ua.StatusBadTooManyOperations, sc)
	}))
	_, sc = tlCall(t, s, ctx, mCloseUpd, h)
	require.Equal(t, ua.StatusOK, sc)
	inUpdate.Store(nil)

	// An Open whose Load panics ends its reservation.
	inLoad.Store(during(func() { panic("load") }))
	require.Panics(t, func() { _, _ = tlCall(t, s, ctx, mOpenMasks, uint32(ua.TrustListMasksAll)) })
	inLoad.Store(nil)

	// A change that ends its goroutine ends its reservation.
	inUpdate.Store(during(func() { runtime.Goexit() }))
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_, _ = tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	}()
	<-exited
	inUpdate.Store(nil)

	// A change that panics ends its reservation.
	inUpdate.Store(during(func() { panic("update") }))
	require.Panics(t, func() {
		_, _ = tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint(p.StrangerCert)), true)
	})
	inUpdate.Store(nil)
	out, sc = tlCall(t, s, ctx, mOpen, byte(fileModeRead))
	require.Equal(t, ua.StatusOK, sc, "the panic ended the change")
	_, sc = tlCall(t, s, ctx, mClose, out[0].Value().(uint32))
	require.Equal(t, ua.StatusOK, sc)
	_, sc = tlCall(t, s, ctx, mRemove, hex.EncodeToString(uapolicy.Thumbprint(p.StrangerCert)), true)
	require.Equal(t, ua.StatusOK, sc)

	require.False(t, held.Load(), "the application was called with the lock of the TrustList")
}
