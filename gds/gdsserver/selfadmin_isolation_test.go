// SPDX-License-Identifier: MIT

package gdsserver

import (
	"crypto/x509"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/gds"
	"github.com/otfabric/go-opcua/ua"
)

// TestSelfAdminWithoutLock: Config.SelfAdmin is asked with no lock of the
// GDS held, so it may call the GDS; its answer counts only if the
// record it was asked about was not replaced by another meanwhile.
func TestSelfAdminWithoutLock(t *testing.T) {
	t.Parallel()
	var e *env
	var replace atomic.Bool
	var asked atomic.Int32
	e = newEnv(t, Config{SelfAdmin: func(rec *gds.ApplicationRecord, _ *x509.Certificate) bool {
		asked.Add(1)
		_ = e.gds.Requests() // takes the lock of the GDS
		if replace.Load() {
			e.gds.mu.Lock()
			id := e.gds.byURI[rec.ApplicationURI]
			a := cloneApplication(e.gds.apps[id])
			a.Record.ProductURI += ":changed"
			e.gds.apps[id] = a
			e.gds.mu.Unlock()
		}
		return true
	}})
	ctx := ctxT(t)
	appID := e.registerClient()
	reqID, err := e.anonymous().StartNewKeyPairRequest(ctx, appID, nil)
	require.NoError(t, err)
	require.NoError(t, e.gds.ApproveRequest(ctx, e.gds.RequestID(reqID), true))

	replace.Store(true)
	_, err = e.anonymous().FinishRequest(ctx, appID, reqID)
	require.ErrorIs(t, err, ua.StatusBadUserAccessDenied, "replaced while asked: refused")
	replace.Store(false)
	res, err := e.anonymous().FinishRequest(ctx, appID, reqID)
	require.NoError(t, err)
	require.NotEmpty(t, res.Certificate)
	require.NotZero(t, asked.Load())
}
