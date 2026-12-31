// SPDX-License-Identifier: MIT

package uasc

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/ua"
)

// TestRenewWhileConfigChanges: a client gives its configuration the certificate
// for the next channel while a renewal of this one can still be under way. The
// renewal names the certificate the channel was made with, and does not read the
// configuration (the race detector tells).
func TestRenewWhileConfigChanges(t *testing.T) {
	cfg := &Config{SecurityPolicyURI: ua.SecurityPolicyURIBasic256Sha256, SecurityMode: ua.MessageSecurityModeSign}
	s := &SecureChannel{kind: client, cfg: cfg, log: callback.NewLogger(nil), serverThumbprint: []byte("this channel")}
	instance := newChannelInstance(s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cfg.Thumbprint = []byte("the next channel")
	}()
	m := instance.newMessage(&ua.OpenSecureChannelRequest{}, id.OpenSecureChannelRequestEncodingDefaultBinary, 1)
	<-done
	require.Equal(t, []byte("this channel"), m.ReceiverCertificateThumbprint)
}
