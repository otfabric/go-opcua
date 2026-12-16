// SPDX-License-Identifier: MIT

package sks

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua"
	"github.com/otfabric/go-opcua/internal/callback"
	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// TestKeySourceDialPanics: a Dial that panics fails the fetch.
func TestKeySourceDialPanics(t *testing.T) {
	_, err := NewKeySource(context.Background(), Config{SecurityGroupID: "sg", Dial: func(context.Context) (*opcua.Client, error) {
		panic("dial bug")
	}})
	require.ErrorIs(t, err, errDialPanicked)
}

// TestKeySourceCallbacksFail: the application code of the refresh (Dial,
// OnUpdate, OnError) that panics or ends the goroutine (runtime.Goexit) does
// not end the refresh.
func TestKeySourceCallbacksFail(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	var dials, updates, errs atomic.Int32
	var fail atomic.Bool
	src, err := NewKeySource(context.Background(), Config{
		SecurityGroupID: "sg",
		NoFutureKeys:    true,
		MinRetry:        10 * time.Millisecond,
		MaxRetry:        20 * time.Millisecond,
		Dial: func(ctx context.Context) (*opcua.Client, error) {
			switch dials.Add(1) {
			case 2:
				runtime.Goexit()
			case 3:
				panic("dial bug")
			}
			if fail.Load() {
				return nil, errors.New("SKS down")
			}
			return dial(ctx, s.url, false)
		},
		OnUpdate: func(*Result) {
			switch updates.Add(1) {
			case 2:
				runtime.Goexit()
			case 3:
				panic("update bug")
			}
		},
		OnError: func(error) {
			switch errs.Add(1) {
			case 2:
				runtime.Goexit()
			case 3:
				panic("error bug")
			}
		},
	})
	require.NoError(t, err)
	// Dial: the 2nd ends the goroutine, the 3rd panics, the 4th fetches.
	src.Refresh()
	require.Eventually(t, func() bool { return updates.Load() >= 2 }, 10*time.Second, time.Millisecond)
	// OnUpdate: the 2nd ended the goroutine, the 3rd panics.
	for want := int32(3); want <= 4; want++ {
		src.Refresh()
		require.Eventually(t, func() bool { return updates.Load() >= want }, 10*time.Second, time.Millisecond)
	}
	// OnError.
	fail.Store(true)
	src.Refresh()
	require.Eventually(t, func() bool { return errs.Load() >= 4 }, 10*time.Second, time.Millisecond)
	fail.Store(false)
	require.Eventually(t, func() bool { return src.Err() == nil }, 10*time.Second, time.Millisecond)
	require.NoError(t, src.Close())
}

// TestPullerCallbacksFail: a DefaultSecurityKeyServices of the background
// sync, and a Dial of a first fetch, that panic or end the goroutine do not
// end the Puller.
func TestPullerCallbacksFail(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	rt, err := pubsub.New(securedConfig(pullEndpoint(s.url)))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	d := testDialer(t)
	var dials, defaults atomic.Int32
	p, err := NewPuller(rt, PullerOptions{
		Interval: 10 * time.Millisecond,
		Dial: func(ctx context.Context, ep *ua.EndpointDescription) (*opcua.Client, error) {
			if dials.Add(1) == 1 {
				runtime.Goexit()
			}
			return d.Dial(ctx, ep)
		},
		DefaultSecurityKeyServices: func() []*ua.EndpointDescription {
			switch defaults.Add(1) {
			case 2:
				runtime.Goexit()
			case 3:
				panic("defaults bug")
			}
			return nil
		},
		Source: Config{MinRetry: time.Hour},
	})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(p.SecurityGroups()) == 1 }, 20*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return defaults.Load() > 4 }, 10*time.Second, time.Millisecond)
	require.GreaterOrEqual(t, dials.Load(), int32(2))
	require.NoError(t, p.Close())
}

// TestPullerGoexitClosesKeySource: a KeySource of the Puller that the runtime
// does not hold is closed also when application code ends the goroutine
// (runtime.Goexit): a DefaultSecurityKeyServices that install calls before it
// sets the KeySource, an OnError that the Sync dropping it calls.
func TestPullerGoexitClosesKeySource(t *testing.T) {
	ks := newKeyService(t, time.Hour, 1)
	s := startSKS(t, ks)
	d := testDialer(t)
	newSource := func() *KeySource {
		src, err := NewKeySource(context.Background(), Config{SecurityGroupID: "sg", Dial: func(ctx context.Context) (*opcua.Client, error) {
			return d.Dial(ctx, pullEndpoint(s.url))
		}})
		require.NoError(t, err)
		cleanup.Register(t, func() { _ = src.Close() })
		return src
	}
	// goexit runs f in a goroutine that f ends, and waits for it.
	goexit := func(f func()) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			f()
		}()
		<-done
	}
	closed := func(src *KeySource) bool {
		select {
		case <-src.done:
			return true
		default:
			return false
		}
	}

	// install.
	rt, err := pubsub.New(securedConfig(pullEndpoint(s.url)))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt.Close() })
	p := &Puller{rt: rt, sources: map[string]*KeySource{}, pending: map[string]*pullFetch{}, conflicts: map[string]bool{},
		opts: PullerOptions{DefaultSecurityKeyServices: func() []*ua.EndpointDescription {
			runtime.Goexit()
			return nil
		}}}
	src := newSource()
	goexit(func() { p.install(context.Background(), "sg", &pullGroup{}, src) })
	require.True(t, closed(src), "install")
	require.Nil(t, rt.KeySource("sg"))

	// Sync: the group "sg" conflicts; OnError, on the lane, ends its
	// goroutine after "gone" was dropped, and the lane goes on.
	other := pullEndpoint(s.url)
	other.Server.ApplicationURI = "urn:other"
	explicit := pubsub.Secure(pubsub.WriterGroup("explicit", 1, time.Hour), encrypt, "sg")
	explicit.SecurityKeyServices = []*ua.EndpointDescription{pullEndpoint(s.url)}
	rt2, err := pubsub.New(pubsub.NewConfiguration(nil, pubsub.AttachWriterGroups(pubsub.UDPConnection("C", "opc.udp://127.0.0.1:4840", uint16(1)),
		explicit, pubsub.Secure(pubsub.WriterGroup("default", 2, time.Hour), encrypt, "sg"))))
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = rt2.Close() })
	src = newSource()
	var reported atomic.Int32
	p = &Puller{rt: rt2, sources: map[string]*KeySource{"gone": src}, pending: map[string]*pullFetch{}, conflicts: map[string]bool{},
		obs: callback.NewLane(observerQueue, 0, func(f func()) { f() }),
		opts: PullerOptions{
			DefaultSecurityKeyServices: func() []*ua.EndpointDescription { return []*ua.EndpointDescription{other} },
			OnError: func(string, error) {
				reported.Add(1)
				runtime.Goexit()
			},
		}}
	goexit(p.Sync)
	require.Eventually(t, func() bool { return reported.Load() == 1 }, 10*time.Second, time.Millisecond)
	require.NoError(t, p.obs.Close(context.Background()))
	require.Equal(t, uint64(1), p.obs.Stats().Exits)
	require.True(t, closed(src), "Sync")
	require.Empty(t, p.SecurityGroups())
}
