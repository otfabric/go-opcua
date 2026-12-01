// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestActionResponsesDoNotBlockReceiving: what a connection receives does not wait
// for the responses to the Action requests before it, of which a bounded number
// waits to be sent.
func TestActionResponsesDoNotBlockReceiving(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), WithActionOptions(ActionOptions{Rate: 1e6, Burst: 1e6}))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	block := func(on bool) {
		bus.mu.Lock()
		bus.blockSend[url] = on
		bus.mu.Unlock()
	}
	block(true)
	cleanup.Register(t, func() { block(false) })
	const n = maxActionResponses + 50
	go func() {
		for i := range uint16(n) {
			bus.inject(url, "", rawRequest(t, 1, 1, i+1, ua.ActionStateExecuting, "c", 1, 2))
		}
	}()
	resp.lock()
	c := resp.conns[0]
	g := c.wgs[0]
	w := g.writers[0]
	resp.unlock()
	require.Eventually(t, func() bool {
		resp.lock()
		defer resp.unlock()
		return w.ctr.ActionRequestsReceived == n
	}, 5*time.Second, time.Millisecond)
	// One is being sent and the queue was full.
	resp.lock()
	queued, failed, err, sending := len(c.act.responses), g.ctr.SendErrors, g.err, c.act.sending
	resp.unlock()
	require.GreaterOrEqual(t, queued, maxActionResponses-1)
	require.Contains(t, []uint64{n - maxActionResponses - 1, n - maxActionResponses}, failed)
	require.ErrorIs(t, err, errActionResponses)
	require.True(t, sending)
}

// TestActionResponsesAreSent: the queued responses are sent in order, and the
// goroutine that sends them ends.
func TestActionResponsesAreSent(t *testing.T) {
	t.Parallel()
	url := memURL(t)
	resp := startReal(t, responderConfig(url, 0, ua.MessageSecurityModeNone), WithActionOptions(ActionOptions{Rate: 1e6, Burst: 1e6}))
	waitRunning(t, resp, "Responder")
	waitResponder(t, resp)
	for range 2 {
		before := len(responses(url))
		for i := range uint16(20) {
			bus.inject(url, "", rawRequest(t, 1, 1, uint16(before)+i+1, ua.ActionStateExecuting, "c", 1, 2))
		}
		require.Eventually(t, func() bool { return len(responses(url)) == before+20 }, 5*time.Second, time.Millisecond)
		for i, r := range responses(url)[before:] {
			require.Equal(t, uint16(before+i+1), r.reqID)
		}
		require.Eventually(t, func() bool {
			resp.lock()
			defer resp.unlock()
			return !resp.conns[0].act.sending
		}, 5*time.Second, time.Millisecond)
	}
}
