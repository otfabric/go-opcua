// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// panickingBatchStore is a batchStore whose next StoreChanges panics when
// armed.
type panickingBatchStore struct {
	batchStore
	armed atomic.Bool
}

func (b *panickingBatchStore) StoreChanges(ctx context.Context, c CertificateChanges) error {
	if b.armed.CompareAndSwap(true, false) {
		panic("test: store panics")
	}
	return b.batchStore.StoreChanges(ctx, c)
}

// TestPushStorePanics: a Store that panics in ApplyChanges fails it as a
// Store error does: Bad_InternalError, nothing applied, the transaction
// discarded (Part 12 §7.10.2) and an error recorded; the next transaction is
// applied.
func TestPushStorePanics(t *testing.T) {
	p := pushPKI(t)
	st := &panickingBatchStore{}
	s := newPushServer(t, PushManagement{Store: st})
	ctx, _ := adminCtx(s)

	st.armed.Store(true)
	_, sc := tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusBadInternalError, sc)
	require.Nil(t, s.push.tx)
	require.Equal(t, [][]byte{p.ClientCert}, s.TrustList().TrustedCertificates)
	d := s.push.diagnostics()
	require.Equal(t, ua.StatusBadInternalError, d.result)
	require.Len(t, d.errs, 1)

	_, sc = tlCall(t, s, ctx, mAdd, p.StrangerCert, true)
	require.Equal(t, ua.StatusOK, sc)
	_, sc = pushCall(t, s, ctx, scObj, mApply)
	require.Equal(t, ua.StatusOK, sc)
	require.Equal(t, [][]byte{p.ClientCert, p.StrangerCert}, s.TrustList().TrustedCertificates)
	require.Len(t, st.stored(), 1)
}
