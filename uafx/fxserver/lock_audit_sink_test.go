// SPDX-License-Identifier: MIT

package fxserver_test

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxserver"
)

// endAuditSink is an EventHistoryProvider of the application that fails, by
// how, on the first audit event of the end of a session.
type endAuditSink struct {
	*server.Historian
	how    string
	failed atomic.Int32
}

func (s *endAuditSink) RecordEvent(notifier *ua.NodeID, ev *server.HistoricalEvent) {
	if et := ev.EventType(); et != nil && et.IntID() == id.AuditSessionEventType && s.failed.CompareAndSwap(0, 1) {
		if s.how == "panic" {
			panic("the audit sink fails")
		}
		runtime.Goexit()
	}
	s.Historian.RecordEvent(notifier, ev)
}

// TestLockReleasedAuditSinkFails: the Lock of a session that ends with
// CloseSession is released (OPC 10000-100 §7.2) when the EventHistoryProvider
// fails on the audit event of the end of the session: another client then
// gets it.
func TestLockReleasedAuditSinkFails(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"panic", "goexit"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			f := newControlFX(t, fxserver.ConnectionOptions{})
			serverObj := ua.NewNumericNodeID(0, id.Server)
			sink := &endAuditSink{Historian: server.NewHistorian(), how: how}
			sink.EnableEvents(serverObj, 100)
			f.srv.SetAuditing(true)
			f.srv.SetHistorian(sink)
			require.NoError(t, f.srv.EnableEventHistory(serverObj, server.EventHistoryOptions{}))

			a, b := f.client(t, appA), f.client(t, appB)
			l := uint32(controlID + restrictLock)
			require.Equal(t, int32(0), f.lockStatus(t, a, l, l+lockInit, "editing"))
			locked, client, _ := f.lockProps(t, l)
			require.True(t, locked)
			require.Equal(t, appA, client)
			assert.Equal(t, int32(-1), f.lockStatus(t, b, l, l+lockInit, ""), "E_AlreadyLocked")

			require.NoError(t, a.Close(context.Background()))
			// The history is written off the goroutine that ends the session.
			require.Eventually(t, func() bool { return sink.failed.Load() == 1 }, 10*time.Second, time.Millisecond)
			// The end of the session releases the Lock alongside, not before,
			// that write.
			require.Eventually(t, func() bool {
				locked, _, _ := f.lockProps(t, l)
				return !locked
			}, 10*time.Second, time.Millisecond, "the Lock of the session is released")
			assert.Equal(t, int32(0), f.lockStatus(t, b, l, l+lockInit, ""), "another client gets it")
		})
	}
}
