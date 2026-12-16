// SPDX-License-Identifier: MIT

package appcall

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
)

type own struct{}

func ownFunc() {}

func TestCall(t *testing.T) {
	old := Limit
	Limit = 20 * time.Millisecond
	cleanup.Register(t, func() { Limit = old })
	errApp := errors.New("app")

	v, err := Call(func() (int, error) { return 7, nil })
	require.NoError(t, err)
	require.Equal(t, 7, v)
	_, err = Call(func() (int, error) { return 0, errApp })
	require.ErrorIs(t, err, errApp)
	_, err = Call(func() (int, error) { panic("codec") })
	require.ErrorIs(t, err, ErrPanic)
	_, err = Call(func() (int, error) { runtime.Goexit(); return 0, nil })
	require.ErrorIs(t, err, ErrExited)

	release := make(chan struct{})
	n := Late()
	_, err = Call(func() (int, error) { <-release; return 0, nil })
	require.ErrorIs(t, err, ErrTimeout)
	require.Equal(t, n+1, Late())
	for range maxRunning - 1 {
		_, err = Call(func() (int, error) { <-release; return 0, nil })
		require.ErrorIs(t, err, ErrTimeout)
	}
	_, err = Call(func() (int, error) { return 0, nil })
	require.ErrorIs(t, err, ErrBusy)
	close(release)
	require.Eventually(t, func() bool { return len(running) == 0 }, 5*time.Second, time.Millisecond)
}

func TestLibrary(t *testing.T) {
	require.True(t, Library(nil))
	require.True(t, Library(own{}))
	require.True(t, Library(&own{}))
	require.True(t, Library(own{}), "cached")
	require.True(t, Library(ownFunc))
	require.True(t, Library(func() {}), "a closure of the module")
	require.False(t, Library(time.Second))
	require.False(t, Library(&time.Timer{}))
	require.False(t, Library(time.Now))
	require.True(t, inModule(module))
}

type encoder struct{ d []byte }

func (e encoder) Encode() ([]byte, error) { return e.d, nil }

func TestEncode(t *testing.T) {
	d, err := Encode(encoder{[]byte{1}})
	require.NoError(t, err)
	require.Equal(t, []byte{1}, d)
	cleanup.Register(t, AsApplication())
	require.False(t, Library(encoder{}))
	require.False(t, Library(ownFunc))
	d, err = Encode(encoder{[]byte{2}})
	require.NoError(t, err)
	require.Equal(t, []byte{2}, d)
}
