// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// heldBatchStore holds its next StoreChanges until proceed is closed.
type heldBatchStore struct {
	batchStore
	hold    chan struct{}
	entered chan struct{}
	proceed chan struct{}
}

func (b *heldBatchStore) StoreChanges(ctx context.Context, c CertificateChanges) error {
	select {
	case <-b.hold:
		b.entered <- struct{}{}
		<-b.proceed
	default:
	}
	return b.batchStore.StoreChanges(ctx, c)
}

// TestPushStoreWithoutLock: the Store of PushManagement is called without
// the lock of the push state: while ApplyChanges writes, the trust list is
// read as it was, and every other change is refused with Bad_ServerTooBusy
// and changes nothing (the end of the session of the transaction too); the
// change is made when the write returns.
func TestPushStoreWithoutLock(t *testing.T) {
	p := pushPKI(t)
	st := &heldBatchStore{hold: make(chan struct{}, 1), entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	s := newPushServer(t, PushManagement{Store: st})
	ctx, sess := adminCtx(s)
	_, sc := tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)

	st.hold <- struct{}{}
	done := make(chan ua.StatusCode, 1)
	go func() {
		_, sc := pushCall(t, s, ctx, scObj, mApply)
		done <- sc
	}()
	<-st.entered
	require.Equal(t, [][]byte{p.ClientCert}, s.TrustList().TrustedCertificates)
	busy := func(name string, sc ua.StatusCode) {
		t.Helper()
		require.Equal(t, ua.StatusBadServerTooBusy, sc, name)
	}
	_, sc = tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	busy("AddCertificate", sc)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	busy("ApplyChanges", sc)
	_, sc = pushCall(t, s, ctx, scObj, mCancel)
	busy("CancelChanges", sc)
	_, sc = tlCall(t, s, ctx, mOpen, byte(0x06))
	busy("Open for writing", sc)
	_, sc = pushCall(t, s, ctx, scObj, mCSR, defaultGroup, rsaType, "", true, make([]byte, 32))
	busy("CreateSigningRequest", sc)
	busy("ResetToServerDefaults", s.push.resetDefaults(ctx, &MethodCaller{SessionID: sess.ID}))
	other, _ := adminCtx(s)
	_, sc = tlCall(t, s, other, mAdd, p.StrangerCert, true)
	busy("AddCertificate of another session", sc)
	require.ErrorIs(t, s.SetGroupTrustList(context.Background(), defaultGroup, &ua.TrustListDataType{}), ua.StatusBadServerTooBusy)
	s.push.sessionEnded(sess.ID)
	// The transaction of UpdateCertificate, CloseAndUpdate and the others.
	s.push.mu.Lock()
	_, sc = s.push.txLocked(sess.ID)
	s.push.mu.Unlock()
	busy("a change of the transaction", sc)

	close(st.proceed)
	require.Equal(t, ua.StatusOK, <-done)
	require.Equal(t, [][]byte{p.ClientCert, p.StrangerCert}, s.TrustList().TrustedCertificates)
	require.Len(t, st.stored(), 1)
}

// TestPushStoreBusyKeepsTransaction: with ApplyImmediately, a DeleteCertificate
// of the session whose change is being written is refused with
// Bad_ServerTooBusy and leaves that change's transaction alone.
func TestPushStoreBusyKeepsTransaction(t *testing.T) {
	p := pushPKI(t)
	st := &heldBatchStore{hold: make(chan struct{}, 1), entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	s := newPushServer(t, PushManagement{Store: st, ApplyImmediately: true})
	ctx, _ := adminCtx(s)

	st.hold <- struct{}{}
	done := make(chan ua.StatusCode, 1)
	go func() {
		_, sc := tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
		done <- sc
	}()
	<-st.entered
	_, sc := pushCall(t, s, ctx, scObj, mDelete, defaultGroup, rsaType)
	require.Equal(t, ua.StatusBadServerTooBusy, sc)
	s.push.mu.Lock()
	tx := s.push.tx
	s.push.mu.Unlock()
	require.NotNil(t, tx)

	close(st.proceed)
	require.Equal(t, ua.StatusOK, <-done)
	require.Equal(t, ua.StatusOK, s.push.diagnostics().result)
	require.Equal(t, [][]byte{p.ClientCert, p.StrangerCert}, s.TrustList().TrustedCertificates)
}

// TestPushCloseAndUpdateBusy: CloseAndUpdate while a change is written is
// refused with Bad_ServerTooBusy and leaves the handle open, so that the
// client can call again.
func TestPushCloseAndUpdateBusy(t *testing.T) {
	s := newPushServer(t, PushManagement{})
	ctx, _ := adminCtx(s)
	out, sc := tlCall(t, s, ctx, mOpen, byte(0x06))
	require.Equal(t, ua.StatusOK, sc)
	h := out[0].Value().(uint32)
	g := s.push.groups[groupApplication]

	s.push.mu.Lock()
	s.push.writing = true
	s.push.mu.Unlock()
	_, sc = tlCall(t, s, ctx, mCloseUpd, h)
	require.Equal(t, ua.StatusBadServerTooBusy, sc)
	require.Equal(t, 1, g.file.OpenCount())

	s.push.mu.Lock()
	s.push.writing = false
	s.push.mu.Unlock()
	_, sc = tlCall(t, s, ctx, mClose, h)
	require.Equal(t, ua.StatusOK, sc)
}
