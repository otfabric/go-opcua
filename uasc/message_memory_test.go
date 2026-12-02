// SPDX-License-Identifier: MIT

package uasc

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestReceive_Memory: a received request carries about the memory it holds
// once decoded, more than its length for one of many small structures.
func TestReceive_Memory(t *testing.T) {
	memory := make(chan int, 1)
	p := newCovPair(t, covNone, covOpts{handle: func(p *covPair, msg *MessageBody) bool {
		memory <- msg.Memory()
		return false // answered by serve
	}})
	p.read(t, 1000)
	encoded := len(covEncodeService(t, covReadRequest(1000)))
	require.Greater(t, <-memory, 2*encoded)
	require.Zero(t, (&MessageBody{Err: ua.StatusBadDecodingError}).Memory())
}
