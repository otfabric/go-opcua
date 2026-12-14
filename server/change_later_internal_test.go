package server

import (
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/ua"
)

// waitAnnounced waits until the changes of notifyLater are announced.
func waitAnnounced(t *testing.T, s *Server) {
	t.Helper()
	require.Eventually(t, func() bool {
		c := &s.laterChanges
		c.mu.Lock()
		defer c.mu.Unlock()
		return !c.running
	}, 10*time.Second, time.Millisecond)
}

// TestNotifyLater: a change is announced on another goroutine, once while
// it waits, in the order the changes came; an application that panics or
// ends the goroutine of the announcer does not keep the changes left from
// being announced.
func TestNotifyLater(t *testing.T) {
	f := newSamplerFixture(t)
	c := &f.srv.laterChanges
	waitAnnounced(t, f.srv) // the namespace of the fixture
	f.srv.notifyLater(nil)
	require.False(t, c.running)

	a := f.ns.AddNewVariableStringNode("later_a", int32(1))
	b := f.ns.AddNewVariableStringNode("later_b", int32(2))
	ia, ib := f.add(1, a.ID(), nil), f.add(2, b.ID(), nil)

	// The announcer is busy: the changes wait, each once.
	c.mu.Lock()
	c.running = true
	c.mu.Unlock()
	f.srv.notifyLater(a.ID())
	f.srv.notifyLater(b.ID())
	f.srv.notifyLater(a.ID())
	c.mu.Lock()
	require.Equal(t, []*ua.NodeID{a.ID(), b.ID()}, c.pending)
	c.mu.Unlock()
	f.srv.announceChanges()
	require.False(t, c.running)
	require.Equal(t, []any{int32(1)}, f.queued(ia))
	require.Equal(t, []any{int32(2)}, f.queued(ib))

	v := int32(3)
	for name, end := range map[string]func(){
		"panic":  func() { panic("value function") },
		"Goexit": runtime.Goexit,
	} {
		t.Run(name, func(t *testing.T) {
			a.SetValueFunc(func() *ua.DataValue {
				end()
				return nil
			})
			before := len(f.queued(ib))
			v++
			require.NoError(t, b.SetAttribute(ua.AttributeIDValue, DataValueFromValue(v)))
			c.mu.Lock()
			c.running = true
			c.mu.Unlock()
			f.srv.notifyLater(a.ID())
			f.srv.notifyLater(b.ID())
			go f.srv.announceChanges()
			waitAnnounced(t, f.srv)
			require.Len(t, f.queued(ib), before+1, "the change after is announced")
			c.mu.Lock()
			require.Empty(t, c.pending)
			c.mu.Unlock()
		})
	}

	// busy runs announceChanges of a, b... on this goroutine as an announcer
	// that came first, with the value function of a.
	busy := func(fn func(), nodes ...*Node) {
		a.SetValueFunc(func() *ua.DataValue {
			fn()
			return nil
		})
		c.mu.Lock()
		c.running = true
		c.mu.Unlock()
		for _, n := range nodes {
			f.srv.notifyLater(n.ID())
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.srv.announceChanges()
		}()
		<-done
		waitAnnounced(t, f.srv)
	}
	t.Run("GoexitLast", func(t *testing.T) {
		busy(runtime.Goexit, a)
		require.False(t, c.running)
	})
	t.Run("GoexitRestPending", func(t *testing.T) {
		before := len(f.queued(ib))
		v++
		require.NoError(t, b.SetAttribute(ua.AttributeIDValue, DataValueFromValue(v)))
		busy(func() {
			f.srv.notifyLater(b.ID()) // b is pending as well as left
			runtime.Goexit()
		}, a, b)
		require.Len(t, f.queued(ib), before+1, "b is announced once")
	})
	t.Run("Unstarted", func(t *testing.T) {
		f.srv.unstarted.Store(true)
		f.srv.notifyLater(b.ID())
		f.srv.unstarted.Store(false)
		require.False(t, c.running)
	})
	t.Run("Closed", func(t *testing.T) {
		before := len(f.queued(ib))
		v++
		require.NoError(t, b.SetAttribute(ua.AttributeIDValue, DataValueFromValue(v)))
		// Close while a is announced: b is not.
		busy(c.close, a, b)
		require.Len(t, f.queued(ib), before)
		f.srv.notifyLater(b.ID())
		require.False(t, c.running)
		// An announcer that ends after Close hands nothing over.
		c.mu.Lock()
		c.closed = false
		c.mu.Unlock()
		busy(func() {
			c.close()
			runtime.Goexit()
		}, a, b)
		require.Empty(t, c.pending)
		require.Len(t, f.queued(ib), before)
	})
}

// reinitHandlers is initHandlers of a server whose handlers a test makes
// again: the announcer of notifyLater, which reads them, is done first.
func reinitHandlers(t *testing.T, s *Server) {
	t.Helper()
	s.unstarted.Store(true)
	waitAnnounced(t, s)
	s.initHandlers()
}

// freeOf reports whether mu is free, or becomes free within a second: an
// announcer of notifyLater may hold it for a moment. A lock the caller
// holds never is.
func freeOf(mu interface {
	TryLock() bool
	Unlock()
}) bool {
	for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		if mu.TryLock() {
			mu.Unlock()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}
