// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/appcall"
	"github.com/otfabric/go-opcua/internal/goid"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
)

// TestBoundedValue: the library calls a value function of the application
// on a goroutine of its own with a deadline; a request calls it itself.
func TestBoundedValue(t *testing.T) {
	old := appcall.Limit
	appcall.Limit = 50 * time.Millisecond
	cleanup.Register(t, func() { appcall.Limit = old })

	me := goid.ID()
	var on uint64
	n := NewVariableNode(ua.NewStringNodeID(1, "v"), "v", ValueFunc(func() *ua.DataValue {
		on = goid.ID()
		return DataValueFromValue(int32(7))
	}))
	require.Equal(t, int32(7), n.Value().Value.Value())
	require.NotEqual(t, me, on, "the library's call")
	require.Equal(t, int32(7), valueOutside(context.Background(), n).Value.Value())
	require.Equal(t, me, on, "a request's call: on its goroutine")

	release := make(chan struct{})
	for f, want := range map[string]struct {
		f  ValueFunc
		st ua.StatusCode
	}{
		"slow":  {func() *ua.DataValue { <-release; return nil }, ua.StatusBadTimeout},
		"panic": {func() *ua.DataValue { panic("value") }, ua.StatusBadInternalError},
		"exit":  {func() *ua.DataValue { runtime.Goexit(); return nil }, ua.StatusBadInternalError},
	} {
		t.Run(f, func(t *testing.T) {
			m := NewNode(ua.NewStringNodeID(1, f), nil, nil, want.f)
			require.Equal(t, want.st, m.Value().Status)
		})
	}
	close(release)

	// A value function of the server is called as it is; serverValue makes
	// one of the application the server's.
	own := NewVariableNode(ua.NewStringNodeID(1, "own"), "own", int32(1))
	require.False(t, own.appValue())
	require.Equal(t, int32(1), own.Value().Value.Value())
	s := NewNode(ua.NewStringNodeID(1, "s"), nil, nil, func() *ua.DataValue { on = goid.ID(); return nil }).serverValue()
	require.False(t, s.appValue())
	s.Value()
	require.Equal(t, me, on)
	s.SetValueFunc(nil)
	require.Nil(t, s.Value())
}
