// SPDX-License-Identifier: MIT

package pubsub

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/security"
)

// TestReplaceKeySource: a KeySource is replaced or removed only if it is the
// one that is set.
func TestReplaceKeySource(t *testing.T) {
	p, err := New(nil)
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	a, b := security.NewKeyRing("g", security.Aes128CTR()), security.NewKeyRing("g", security.Aes128CTR())
	require.False(t, p.ReplaceKeySource("g", a, b))
	require.Nil(t, p.KeySource("g"))
	require.True(t, p.ReplaceKeySource("g", nil, a))
	require.False(t, p.ReplaceKeySource("g", nil, b))
	require.Same(t, a, p.KeySource("g"))
	require.False(t, p.ReplaceKeySource("g", b, nil))
	require.True(t, p.ReplaceKeySource("g", a, b))
	require.Same(t, b, p.KeySource("g"))
	require.True(t, p.ReplaceKeySource("g", b, nil))
	require.Nil(t, p.KeySource("g"))
}
