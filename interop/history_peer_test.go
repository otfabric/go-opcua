//go:build interop

// SPDX-License-Identifier: MIT

// Peer HistoryRead raw tests (O→S / M→S).
// COVERAGE.md: history / history.read.raw

package interop

import "testing"

func TestGoServer_Open62541Client_HistoryReadRaw(t *testing.T) {
	t.Run("coverage/history.read.raw/open62541-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, "OPEN62541_IMAGE", defaultOpen62541Image, "history-read")
		assertPeerClientHistoryRaw(t, runOpen62541ClientResult)
	})
}

func TestGoServer_MiloClient_HistoryReadRaw(t *testing.T) {
	t.Run("coverage/history.read.raw/milo-client-to-go-server", func(t *testing.T) {
		requireAdapterOp(t, "MILO_IMAGE", defaultMiloImage, "history-read")
		assertPeerClientHistoryRaw(t, runMiloClientResult)
	})
}
