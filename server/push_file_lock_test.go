// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uapolicy"
)

// TestPushFilesOffLock: push management opens the TrustList file of a group
// without its lock, counts the Open meanwhile as an open handle for
// AddCertificate and RemoveCertificate, and closes a handle for writing
// again when another session began a transaction meanwhile. The work a
// change leaves for after the lock runs once it is released.
func TestPushFilesOffLock(t *testing.T) {
	p := pushPKI(t)
	s := newPushServer(t, PushManagement{})
	m := s.push
	g := m.groups[groupApplication]
	var during func()
	held := false
	g.file.cfg.Authorize = func(context.Context, *MethodCaller, ua.OpenFileMode) ua.StatusCode {
		if m.mu.TryLock() {
			m.mu.Unlock()
		} else {
			held = true
		}
		if f := during; f != nil {
			during = nil
			f()
		}
		return ua.StatusOK
	}
	a, _ := adminCtx(s)
	b, _ := adminCtx(s)

	// An Open that runs counts as an open handle.
	during = func() {
		_, sc := tlCall(t, s, b, mAdd, p.StrangerCert, true)
		require.Equal(t, ua.StatusBadInvalidState, sc)
		_, sc = tlCall(t, s, b, mRemove, hex.EncodeToString(uapolicy.Thumbprint(p.ClientCert)), true)
		require.Equal(t, ua.StatusBadInvalidState, sc)
	}
	out, sc := tlCall(t, s, a, mOpen, byte(fileModeRead))
	require.Equal(t, ua.StatusOK, sc)
	_, sc = tlCall(t, s, a, mClose, out[0].Value().(uint32))
	require.Equal(t, ua.StatusOK, sc)
	require.False(t, held, "the file was opened with the lock of push management")

	// A transaction of another session that began while the file was
	// opened for writing closes the handle.
	during = func() {
		out, sc := tlCall(t, s, b, mOpen, byte(fileModeWrite|fileModeEraseExisting))
		require.Equal(t, ua.StatusOK, sc)
		_, sc = tlCall(t, s, b, mClose, out[0].Value().(uint32))
		require.Equal(t, ua.StatusOK, sc)
	}
	_, sc = tlCall(t, s, a, mOpen, byte(fileModeWrite|fileModeEraseExisting))
	require.Equal(t, ua.StatusBadTransactionPending, sc)
	require.Zero(t, g.file.OpenCount(), "the handle was closed again")
	require.Zero(t, g.opening)

	// A reset to the defaults while the file is opened closes the handle,
	// as it closes the others.
	caller := func(ctx context.Context) *MethodCaller {
		c, _ := ctx.Value(methodCallerKey{}).(*MethodCaller)
		return c
	}
	during = func() { require.Equal(t, ua.StatusOK, m.resetDefaults(b, caller(b))) }
	out, sc = tlCall(t, s, a, mOpen, byte(fileModeRead))
	require.Equal(t, ua.StatusOK, sc)
	require.Zero(t, g.file.OpenCount(), "the reset closed the handle")
	_, sc = tlCall(t, s, a, mClose, out[0].Value().(uint32))
	require.Equal(t, ua.StatusBadInvalidArgument, sc)

	m.masksRead = func() { require.Equal(t, ua.StatusOK, m.resetDefaults(b, caller(b))) }
	_, sc = tlCall(t, s, a, mOpenMasks, uint32(ua.TrustListMasksAll))
	require.Equal(t, ua.StatusOK, sc)
	require.Zero(t, g.file.OpenCount(), "the reset closed the handle of OpenWithMasks")
	m.masksRead = nil

	// CloseAndUpdate counts as an open handle until its change is made.
	out, sc = tlCall(t, s, a, mOpen, byte(fileModeWrite|fileModeEraseExisting))
	require.Equal(t, ua.StatusOK, sc)
	h := out[0].Value().(uint32)
	_, sc = tlCall(t, s, a, mWrite, h, encodeTL(t, &ua.TrustListDataType{SpecifiedLists: uint32(ua.TrustListMasksTrustedCertificates), TrustedCertificates: [][]byte{p.ClientCert}}))
	require.Equal(t, ua.StatusOK, sc)
	during = func() {
		_, sc := tlCall(t, s, b, mAdd, p.StrangerCert, true)
		require.Equal(t, ua.StatusBadInvalidState, sc)
	}
	_, sc = tlCall(t, s, a, mCloseUpd, h)
	require.Equal(t, ua.StatusOK, sc)
	require.Nil(t, during, "CloseAndUpdate asked Authorize again")
	m.mu.Lock()
	m.tx = nil
	m.mu.Unlock()

	// The work left for after the lock runs without it.
	ran := false
	m.mu.Lock()
	m.after = append(m.after, func() {
		require.True(t, m.mu.TryLock(), "after runs with the lock")
		m.mu.Unlock()
		ran = true
	})
	m.unlock()
	require.True(t, ran)
	require.Empty(t, m.after)

	// One that panics does not stop the others.
	ran = false
	m.mu.Lock()
	m.after = append(m.after, func() { panic("after") }, func() { ran = true })
	require.PanicsWithValue(t, "after", m.unlock)
	require.True(t, ran)
	require.True(t, m.mu.TryLock(), "the lock was released")
	m.mu.Unlock()
}
