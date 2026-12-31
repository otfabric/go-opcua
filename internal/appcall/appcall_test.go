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
	cleanup.Register(t, SetLimit(5*time.Second))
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

	defer SetLimit(20 * time.Millisecond)() // only for the calls that are late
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

// TestSetLimit: a call that is left behind reads the limit while a test sets
// it, and the limit is what it was afterwards.
func TestSetLimit(t *testing.T) {
	require.Equal(t, defaultLimit, Limit())
	began, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		close(began)
		for range 100 {
			_, _ = Call(func() (int, error) { return 0, nil })
		}
	}()
	<-began
	restore := SetLimit(time.Minute)
	require.Equal(t, time.Minute, Limit())
	<-done
	restore()
	require.Equal(t, defaultLimit, Limit())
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

type decoder struct{ got []byte }

func (d *decoder) Decode(b []byte) (int, error) { d.got = append(d.got, b...); return len(b), nil }

func TestDecode(t *testing.T) {
	d := &decoder{}
	n, err := Decode(d, []byte{1, 2})
	require.NoError(t, err)
	require.Equal(t, 2, n)
	cleanup.Register(t, AsApplication())
	d = &decoder{}
	b := []byte{3}
	n, err = Decode(d, b)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	b[0] = 9
	require.Equal(t, []byte{3}, d.got, "a copy")
}

// TestPool: a Pool has slots of its own; a panic carries its value and
// stack.
func TestPool(t *testing.T) {
	p := NewPool(0) // one slot at least
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_, _ = CallIn(p, func() (int, error) { close(started); <-release; return 1, nil })
	}()
	<-started
	_, err := CallIn(p, func() (int, error) { return 2, nil })
	require.ErrorIs(t, err, ErrBusy)
	v, err := Call(func() (int, error) { return 3, nil })
	require.NoError(t, err, "the codecs' slots are their own")
	require.Equal(t, 3, v)
	close(release)

	_, err = CallIn(NewPool(1), func() (int, error) { panic("pool") })
	var pe *PanicError
	require.ErrorAs(t, err, &pe)
	require.Equal(t, "pool", pe.Value)
	require.Contains(t, string(pe.Stack), "goroutine")
	require.Contains(t, err.Error(), "panicked: pool")
}
