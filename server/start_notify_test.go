// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestNotifyBesideStart: what notifies beside Start (the configuration that
// is restored does, and applications may) finds the services or none.
func TestNotifyBesideStart(t *testing.T) {
	t.Parallel()
	srv, err := New(EndPoint("localhost", 0), InsecureNoSecurity(), EnableAuthMode(ua.UserTokenTypeAnonymous))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = srv.Close() })
	obj := ua.NewNumericNodeID(0, id.Server)
	notify := func() {
		srv.ChangeNotification(ua.NewNumericNodeID(0, id.ServerServerStatus))
		assert.NoError(t, srv.EmitEvent(obj, &ua.EventFieldList{}))
		srv.ReportEvent(&BaseEvent{})
		srv.reevaluateItems(func(*MonitoredItem) bool { return false })
	}
	require.Nil(t, srv.monitoredItems())
	notify()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				notify()
			}
		}
	})
	require.NoError(t, srv.Start(context.Background()))
	close(stop)
	wg.Wait()
	require.NotNil(t, srv.monitoredItems())
	notify()
}
