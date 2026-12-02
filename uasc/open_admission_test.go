// SPDX-License-Identifier: MIT

package uasc

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// TestServerOPN_Admission: OpenSecureChannelAdmission is asked before the
// asymmetric work of an issue and of a renewal, not for the policy None; a
// request it refuses is answered with the Error message
// Bad_TcpServerTooBusy and opens no channel.
func TestServerOPN_Admission(t *testing.T) {
	t.Run("admitted", func(t *testing.T) {
		var mu sync.Mutex
		var asked []bool
		p := newCovPair(t, covRSA, covOpts{tweakServer: func(c *Config) {
			c.OpenSecureChannelAdmission = func(renewal bool) error {
				mu.Lock()
				defer mu.Unlock()
				asked = append(asked, renewal)
				return nil
			}
		}})
		require.NoError(t, p.client.Renew(context.Background()))
		mu.Lock()
		defer mu.Unlock()
		require.Equal(t, []bool{false, true}, asked)
	})

	t.Run("refused", func(t *testing.T) {
		p := newCovPair(t, covECC, covOpts{noOpen: true, tweakServer: func(c *Config) {
			c.OpenSecureChannelAdmission = func(bool) error { return ua.StatusBadTCPServerTooBusy }
		}})
		require.ErrorIs(t, p.client.Open(context.Background()), ua.StatusBadTCPServerTooBusy)
		p.waitSrvErr(t, ua.StatusBadTCPServerTooBusy)
		c, _ := token(p.server)
		require.Zero(t, c, "no channel was opened")
	})

	t.Run("None", func(t *testing.T) {
		p := newCovPair(t, covNone, covOpts{tweakServer: func(c *Config) {
			c.OpenSecureChannelAdmission = func(bool) error { t.Error("asked for the policy None"); return nil }
		}})
		require.NoError(t, p.client.Renew(context.Background()))
	})
}
