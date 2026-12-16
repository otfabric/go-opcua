package server

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// TestServerMetricsOnLane: the ServerMetrics run on their lane, in order,
// and one that blocks holds back no request.
func TestServerMetricsOnLane(t *testing.T) {
	block := make(chan struct{})
	m := &exitingMetrics{}
	blocking := &blockingMetrics{exitingMetrics: m, block: block}
	s, ns, _, hdr, _ := decisionServer(t, nil, WithMetrics(blocking))
	nid := ns.AddNewVariableStringNode("mol", int32(1)).ID()
	write := &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}}
	resp, exited := serveExiting(s, write)
	require.False(t, exited)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.WriteResponse).Results)
	write.RequestHeader = reqHeader() // without a session: an error
	resp, _ = serveExiting(s, write)
	require.Equal(t, ua.StatusBadSessionIDInvalid, resp.Header().ServiceResult)
	close(block)
	require.Eventually(t, func() bool {
		return slices.Equal([]string{"OnRequest", "OnResponse", "OnRequest", "OnError"}, m.called())
	}, 10*time.Second, time.Millisecond)
	require.Zero(t, s.MetricsDropped())
}

// blockingMetrics blocks its first call until block is closed.
type blockingMetrics struct {
	*exitingMetrics
	block chan struct{}
}

func (m *blockingMetrics) OnRequest(svc string) {
	<-m.block
	m.exitingMetrics.OnRequest(svc)
}

// multiExitMetrics ends the goroutine in each method of on.
type multiExitMetrics struct {
	on    map[string]bool
	mu    sync.Mutex
	calls []string
}

func (m *multiExitMetrics) called() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

func (m *multiExitMetrics) call(method string) {
	m.mu.Lock()
	m.calls = append(m.calls, method)
	m.mu.Unlock()
	if m.on[method] {
		exits.fail()
	}
}

func (m *multiExitMetrics) OnRequest(string)                     { m.call("OnRequest") }
func (m *multiExitMetrics) OnResponse(string, time.Duration)     { m.call("OnResponse") }
func (m *multiExitMetrics) OnError(string, time.Duration, error) { m.call("OnError") }

// TestServerMetricsExitCombinations: a request whose handler fails is
// answered with Bad_InternalError, audited once as failed and reported once
// with OnError, also when OnError ends the goroutine too; metrics that end
// their goroutine fail no request.
func TestServerMetricsExitCombinations(t *testing.T) {
	for _, x := range []struct {
		name    string
		on      []string
		handler exitHow
	}{
		{"OnRequest and OnResponse exit", []string{"OnRequest", "OnResponse"}, ""},
		{"handler and OnError exit", []string{"OnError"}, exits},
		{"handler exits", nil, exits},
		{"handler panics", nil, panics},
		{"handler panics, OnError exits", []string{"OnError"}, panics},
	} {
		t.Run(x.name, func(t *testing.T) {
			m := &multiExitMetrics{on: map[string]bool{}}
			for _, on := range x.on {
				m.on[on] = true
			}
			s, ns, _, hdr, audits := decisionServer(t, nil, WithMetrics(m))
			nid := ns.AddNewVariableStringNode("mex", int32(1)).ID()
			if x.handler != "" {
				s.handlers[ua.ServiceTypeID(&ua.WriteRequest{})] = func(context.Context, *uasc.SecureChannel, ua.Request, uint32) (ua.Response, error) {
					x.handler.fail()
					return nil, nil
				}
			}
			write := &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}}
			resp, _ := serveExiting(s, write)
			require.NotNil(t, resp)
			good, bad := auditStatuses(audits(id.AuditWriteUpdateEventType))
			if x.handler == "" {
				require.Equal(t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.WriteResponse).Results)
				require.Equal(t, int32(7), nodeValue(t, s, nid))
				require.Eventually(t, func() bool { return slices.Equal([]string{"OnRequest", "OnResponse"}, m.called()) }, 10*time.Second, time.Millisecond)
				require.Equal(t, []int{1, 0}, []int{good, bad})
				return
			}
			require.Equal(t, ua.StatusBadInternalError, resp.Header().ServiceResult)
			require.Equal(t, int32(1), nodeValue(t, s, nid))
			require.Eventually(t, func() bool { return slices.Equal([]string{"OnRequest", "OnError"}, m.called()) }, 10*time.Second, time.Millisecond)
			require.Equal(t, []int{0, 1}, []int{good, bad})
		})
	}
}
