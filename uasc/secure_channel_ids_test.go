// SPDX-License-Identifier: MIT

package uasc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSecureChannelIDs: the SecureChannelId and TokenId are those of the
// active instance, 0 before the channel is open.
func TestSecureChannelIDs(t *testing.T) {
	s := &SecureChannel{}
	require.Zero(t, s.SecureChannelID())
	require.Zero(t, s.SecurityTokenID())
	s.activeInstance = &channelInstance{secureChannelID: 7, securityTokenID: 3}
	require.Equal(t, uint32(7), s.SecureChannelID())
	require.Equal(t, uint32(3), s.SecurityTokenID())
}
