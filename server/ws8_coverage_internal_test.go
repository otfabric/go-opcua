package server

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// exitAttrAccess tells the permissions of attributes, so that the sampler
// asks it for the user attributes of an item.
type exitAttrAccess struct{ *exitAccess }

func (a exitAttrAccess) CheckReadAttribute(_ context.Context, _ *Session, nid *ua.NodeID, _ ua.AttributeID) ua.StatusCode {
	return a.check(nid)
}

func (a exitAttrAccess) CheckWriteAttribute(_ context.Context, _ *Session, nid *ua.NodeID, _ ua.AttributeID) ua.StatusCode {
	return a.check(nid)
}

// TestCallbackExitUserAttributes: an AccessController that ends the goroutine
// while the sampler asks it for a user attribute fails the item.
func TestCallbackExitUserAttributes(t *testing.T) {
	f := newSamplerFixture(t)
	var fail atomic.Bool
	n := f.node("rw_int32")
	f.srv.cfg.accessController = exitAttrAccess{&exitAccess{exit: func(nid *ua.NodeID) bool { return fail.Load() && nid.Equal(n) }}}
	f.sub.Session = f.srv.sb.NewSession()
	item := f.add(1, n, func(mi *MonitoredItem) { mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDUserAccessLevel })
	fail.Store(true)
	dv := f.svc.readSample(item)
	require.Equal(t, ua.StatusBadInternalError, dv.Status)
	require.True(t, item.exited.Load())
}

// TestCallbackExitEventPublish: an event item whose AccessController ends the
// goroutine when the event is published is not sent it, and fails.
func TestCallbackExitEventPublish(t *testing.T) {
	f := newSamplerFixture(t)
	var fail atomic.Bool
	f.srv.cfg.accessController = &exitAccess{exit: func(*ua.NodeID) bool { return fail.Load() }}
	f.sub.Session = f.srv.sb.NewSession()
	f.sub.Session.setRoles(adminRoles())
	item := f.add(1, ua.NewNumericNodeID(0, id.Server), func(mi *MonitoredItem) {
		mi.isEvent = true
		mi.Req.ItemToMonitor.AttributeID = ua.AttributeIDEventNotifier
	})
	fail.Store(true)
	send, _ := f.srv.eventSendable(item, &BaseEvent{EventType: ua.NewNumericNodeID(0, id.AuditEventType), audit: true})
	require.False(t, send)
	require.True(t, item.exited.Load())
}

// TestDecideOffWorkerRefused: a decision the executor does not run denies.
func TestDecideOffWorkerRefused(t *testing.T) {
	s := newTestServer()
	s.cfg.accessController = &exitAccess{}
	require.NoError(t, s.workerDecisions().Close(context.Background()))
	d := s.decideOffWorker(nil, accessOnSample, func(context.Context) ua.StatusCode { return ua.StatusOK })
	require.Equal(t, ua.StatusBadUserAccessDenied, d.st)
	require.False(t, d.exited)
	s.closeWorkerDecisions(context.Background())
}

// TestNoMetricsLane: without ServerMetrics there is no lane.
func TestNoMetricsLane(t *testing.T) {
	require.Nil(t, newMetricsLane(nil, callback.NewLogger(slog.New(slog.DiscardHandler))))
}

// TestCertAlarmOfRemovedCondition: an alarm whose condition was removed is
// not updated.
func TestCertAlarmOfRemovedCondition(t *testing.T) {
	a := &certAlarms{m: &pushManager{s: newTestServer()}}
	c := &Condition{cfg: ConditionConfig{Name: "gone"}}
	c.st.removed = true
	a.update(c, true, 100, "expired")
}
