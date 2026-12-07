// SPDX-License-Identifier: MIT

package security

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/server"
)

// TestSecurity_UnauthenticatedAuditRate: with auditing, the requests of
// clients without security beyond WithUnauthenticatedAuditRate are not
// audited one by one: they are counted, in a summary audit event, and a
// channel or session they would open is refused or its audit summarized. The
// rate cannot be raised above the default or turned off.
func TestSecurity_UnauthenticatedAuditRate(t *testing.T) {
	for _, bad := range [][2]int{{0, 1}, {129, 1}, {4, 4}, {4, 0}} {
		_, err := server.New(server.WithUnauthenticatedAuditRate(bad[0], bad[1]))
		require.Error(t, err, "%v", bad)
	}

	srv, url := newServer(t, secureServerOpts(t, server.WithAuditing(true), server.WithUnauthenticatedAuditRate(1, 1))...)
	for range 5 {
		if c, err := dialClient(t, url); err == nil {
			_ = c.Close(context.Background())
		}
	}
	rejected := srv.ResourceUsage().Rejected
	require.NotZero(t, rejected[server.LimitAuditAggregated]+rejected[server.LimitUnauthenticatedRefused],
		"five clients without security within the rate of one a second")
}
