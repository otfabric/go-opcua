// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/ua"
)

// appSource is a KeySource of the application: it does what do says.
type appSource struct {
	security.KeySource
	do func()
}

func (s *appSource) CurrentKeys() (*security.Keys, error) { s.do(); return s.KeySource.CurrentKeys() }
func (s *appSource) Policy() security.Policy              { s.do(); return s.KeySource.Policy() }
func (s *appSource) RequestKeys()                         { s.do() }
func (s *appSource) KeysForToken(id uint32) (*security.Keys, error) {
	s.do()
	return s.KeySource.KeysForToken(id)
}

// TestIsolatedKeySource: a KeySource of the application runs off the
// worker, with a deadline; the library's own run on it.
func TestIsolatedKeySource(t *testing.T) {
	old := keyCallLimit
	keyCallLimit = 20 * time.Millisecond
	cleanup.Register(t, func() { keyCallLimit = old })
	p, err := New(&ua.PubSubConfigurationDataType{})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })

	ring := testRing(t)
	require.Equal(t, security.KeySource(ring), p.isolated(ring), "the library's KeyRing")
	release := make(chan struct{})
	cleanup.Register(t, func() { close(release) })
	for name, x := range map[string]struct {
		do   func()
		want error
	}{
		"returns":  {func() {}, nil},
		"panics":   {func() { panic("keys") }, errKeysPanic},
		"exits":    {runtime.Goexit, errKeysPanic},
		"too late": {func() { <-release }, errKeysLate},
	} {
		src := p.isolated(&appSource{KeySource: ring, do: x.do})
		_, ok := src.(isolatedSource)
		require.True(t, ok, name)
		k, err := src.CurrentKeys()
		require.True(t, errors.Is(err, x.want), "%s: %v", name, err)
		require.Equal(t, x.want == nil, k != nil, name)
		require.Equal(t, x.want == nil, src.Policy() != nil, name)
		src.(security.KeyRequester).RequestKeys()
		cur, _ := ring.CurrentKeys()
		k, err = src.KeysForToken(cur.TokenID)
		require.True(t, errors.Is(err, x.want), "%s: %v", name, err)
		require.Equal(t, x.want == nil, k != nil, name)
	}
}
