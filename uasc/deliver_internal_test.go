// SPDX-License-Identifier: MIT

package uasc

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uacp"
)

// TestDeliverFullChannel: a response for a request whose channel still holds
// an earlier error is dropped, not blocked on.
func TestDeliverFullChannel(t *testing.T) {
	s := &SecureChannel{c: &uacp.Conn{}}
	h := pendingRequest{ch: make(chan *MessageBody, 1)}
	first, second := &MessageBody{RequestID: 1}, &MessageBody{RequestID: 1}
	s.deliver(h, first)
	s.deliver(h, second)
	require.Same(t, first, <-h.ch)
	require.Empty(t, h.ch)
}

// TestHandleOpenSecureChannelRequestWrongType: another request than
// OpenSecureChannel is refused.
func TestHandleOpenSecureChannelRequestWrongType(t *testing.T) {
	s := &SecureChannel{cfg: &Config{}}
	require.ErrorIs(t, s.handleOpenSecureChannelRequest(1, &ua.ReadRequest{}), ua.StatusBadUnexpectedError)
}
