// SPDX-License-Identifier: MIT

package security

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestSecurity_HandshakeRate: with one token of WithHandshakeRate and
// requests handled one at a time, the OpenSecureChannel of a secured client
// takes the token and its CreateSession finds none: it fails at once with
// Bad_ResourceUnavailable and is counted. A client without security takes no
// token and connects.
func TestSecurity_HandshakeRate(t *testing.T) {
	srv, url := newServer(t, secureServerOpts(t,
		server.WithHandshakeRate(0.001, 1), server.WithParallelSessions(false))...)

	ep := endpointFor(t, url, ua.SecurityPolicyURIBasic256Sha256, ua.MessageSecurityModeSignAndEncrypt)
	c, err := dialClient(t, url, secureClientOpts(t, ep, ua.UserTokenTypeAnonymous)...)
	require.ErrorIs(t, err, ua.StatusBadResourceUnavailable)
	require.Nil(t, c)
	require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[server.LimitHandshakeRefused])

	newClient(t, url)
	require.Equal(t, uint64(1), srv.ResourceUsage().Rejected[server.LimitHandshakeRefused])
}
