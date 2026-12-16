// SPDX-License-Identifier: MIT

package pubsub

import (
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/appcall"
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
	cleanup.Register(t, func() { keyCallLimit = old })
	// A runtime with the limit of the case: its executor reads it.
	runtimeWith := func(limit time.Duration) *PubSub {
		keyCallLimit = limit
		p, err := New(&ua.PubSubConfigurationDataType{})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = p.Close() })
		return p
	}
	p := runtimeWith(5 * time.Second)

	ring := testRing(t)
	require.Equal(t, security.KeySource(ring), p.isolated(ring, "sg"), "the library's KeyRing")
	release := make(chan struct{})
	var releaseOnce sync.Once
	cleanup.Register(t, func() { releaseOnce.Do(func() { close(release) }) })
	for _, x := range []struct {
		name string
		do   func()
		want error
	}{
		{"returns", func() {}, nil},
		{"panics", func() { panic("keys") }, errKeysPanic},
		{"exits", runtime.Goexit, errKeysPanic},
		{"too late", func() { <-release }, errKeysLate},
	} {
		name := x.name
		q := p
		if x.want == errKeysLate {
			q = runtimeWith(20 * time.Millisecond)
			// Released before the runtime closes, which waits for it.
			cleanup.Register(t, func() { releaseOnce.Do(func() { close(release) }) })
		}
		src := q.isolated(&appSource{KeySource: ring, do: x.do}, name)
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

	// A lookup of the application, with the deadline.
	restore := appcall.AsApplication()
	require.Same(t, ring, p.lookupKeySource(func(string) security.KeySource { return ring }, "sg"))
	require.Nil(t, p.lookupKeySource(func(string) security.KeySource { panic("lookup") }, "sg"))
	restore()
	require.Same(t, ring, p.lookupKeySource(func(string) security.KeySource { return ring }, "sg"), "the library's, inline")

	// After Close the calls fail, also when none was made before.
	q, err := New(&ua.PubSubConfigurationDataType{})
	require.NoError(t, err)
	require.NoError(t, q.Close())
	_, err = q.isolated(&appSource{KeySource: ring, do: func() {}}, "sg").CurrentKeys()
	require.ErrorIs(t, err, errKeysLate)
}

// The EventSource calls of a writer are made in order, each after the one
// before has returned.
func TestWriterEventsOrdered(t *testing.T) {
	p, err := New(&ua.PubSubConfigurationDataType{})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = p.Close() })
	w := &dataSetWriter{}
	var got []int
	gate, done := make(chan struct{}), make(chan struct{})
	p.lock()
	p.goWriterEvents(w, func() { <-gate; got = append(got, 1) })
	p.goWriterEvents(w, func() { got = append(got, 2); close(done) })
	p.unlock()
	close(gate)
	<-done
	require.Equal(t, []int{1, 2}, got)
}
