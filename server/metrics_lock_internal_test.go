package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uasc"
)

// lockCheckingMetrics records whether the lock of the requests was free in
// each call.
type lockCheckingMetrics struct {
	s     *Server
	calls []string
	free  []bool
}

func (m *lockCheckingMetrics) check(name string) {
	free := m.s.serviceMu.TryLock()
	if free {
		m.s.serviceMu.Unlock()
	}
	m.calls, m.free = append(m.calls, name), append(m.free, free)
}

func (m *lockCheckingMetrics) OnRequest(string)                     { m.check("OnRequest") }
func (m *lockCheckingMetrics) OnResponse(string, time.Duration)     { m.check("OnResponse") }
func (m *lockCheckingMetrics) OnError(string, time.Duration, error) { m.check("OnError") }

// TestServerMetricsOffLock: the ServerMetrics are called without the lock of
// the requests, before it is taken and after it is released.
func TestServerMetricsOffLock(t *testing.T) {
	m := &lockCheckingMetrics{}
	s, ns, _, hdr, _ := decisionServer(t, nil, WithMetrics(m))
	m.s = s
	nid := ns.AddNewVariableStringNode("mol", int32(1)).ID()
	write := &ua.WriteRequest{RequestHeader: hdr, NodesToWrite: []*ua.WriteValue{{NodeID: nid, AttributeID: ua.AttributeIDValue, Value: int32Value(7)}}}
	resp, exited := serveExiting(s, write)
	require.False(t, exited)
	require.Equal(t, []ua.StatusCode{ua.StatusOK}, resp.(*ua.WriteResponse).Results)
	write.RequestHeader = reqHeader() // without a session: an error
	resp, _ = serveExiting(s, write)
	require.Equal(t, ua.StatusBadSessionIDInvalid, resp.Header().ServiceResult)
	require.Equal(t, []string{"OnRequest", "OnResponse", "OnRequest", "OnError"}, m.calls)
	require.Equal(t, []bool{true, true, true, true}, m.free)
}

// multiExitMetrics ends the goroutine in each method of on.
type multiExitMetrics struct {
	on    map[string]bool
	calls []string
}

func (m *multiExitMetrics) call(method string) {
	m.calls = append(m.calls, method)
	if m.on[method] {
		exits.fail()
	}
}

func (m *multiExitMetrics) OnRequest(string)                     { m.call("OnRequest") }
func (m *multiExitMetrics) OnResponse(string, time.Duration)     { m.call("OnResponse") }
func (m *multiExitMetrics) OnError(string, time.Duration, error) { m.call("OnError") }

// TestServerMetricsExitCombinations: a request whose handler or OnRequest fails
// is answered with Bad_InternalError, audited once as failed and reported once
// with OnError, also when OnError ends the goroutine too.
func TestServerMetricsExitCombinations(t *testing.T) {
	for _, x := range []struct {
		name    string
		on      []string
		handler exitHow
	}{
		{"OnRequest and OnError exit", []string{"OnRequest", "OnError"}, ""},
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
			require.Equal(t, ua.StatusBadInternalError, resp.Header().ServiceResult)
			require.Equal(t, int32(1), nodeValue(t, s, nid))
			require.Equal(t, []string{"OnRequest", "OnError"}, m.calls)
			good, bad := auditStatuses(audits(id.AuditWriteUpdateEventType))
			require.Equal(t, []int{0, 1}, []int{good, bad})
		})
	}
}
