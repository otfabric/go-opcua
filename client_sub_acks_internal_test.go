// SPDX-License-Identifier: MIT

package opcua

import (
	"log/slog"
	"testing"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/otfabric/go-opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestPendingAcksBounded: the acknowledgements of Publish requests that fail
// are sent again, the newest of them when there are many.
func TestPendingAcksBounded(t *testing.T) {
	c := newNotifyTestClient(t)
	c.cfg.logger = callback.NewLogger(slog.Default())
	const rounds = 10_000
	ack := func(i int) *ua.SubscriptionAcknowledgement {
		return &ua.SubscriptionAcknowledgement{SubscriptionID: 1, SequenceNumber: uint32(i + 1)}
	}
	for i := range rounds {
		sent := c.pendingAcks
		c.pendingAcks = []*ua.SubscriptionAcknowledgement{}
		c.subMux.Lock()
		c.addAcksNeedsSubMuxLock(ack(i))
		c.subMux.Unlock()
		c.restorePendingAcks(sent) // the request got a ServiceFault
		require.LessOrEqual(t, len(c.pendingAcks), 4096)
	}
	require.Len(t, c.pendingAcks, 4096)
	require.Equal(t, uint32(rounds), c.pendingAcks[4095].SequenceNumber)
	require.Equal(t, uint32(rounds-4095), c.pendingAcks[0].SequenceNumber)

	// The retries of an acknowledgement that is dropped are forgotten.
	refused := ack(0)
	c.pendingAcks = nil
	c.subMux.Lock()
	defer c.subMux.Unlock()
	c.handleAcksNeedsSubMuxLock([]*ua.SubscriptionAcknowledgement{refused}, []ua.StatusCode{ua.StatusBadTimeout})
	require.Len(t, c.ackRetries, 1)
	for i := range 4096 {
		c.addAcksNeedsSubMuxLock(ack(i + 1))
	}
	require.Len(t, c.pendingAcks, 4096)
	require.Empty(t, c.ackRetries)
}
