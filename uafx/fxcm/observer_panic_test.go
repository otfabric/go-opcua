// SPDX-License-Identifier: MIT

package fxcm

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/uafx"
)

// syncBuffer is a bytes.Buffer for a logger of several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestObserverPanics: an Observer that panics on every Event, as
// Options.Observer and as one AddObserver added, changes nothing the Manager
// does: the run completes, the other Observers get every Event, the panic is
// logged and remove returns.
func TestObserverPanics(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	panics := ObserverFunc(func(Event) { panic("test: Observer panics") })
	m := offlineManager(t, Options{Observer: panics, Logger: slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(logs, nil)})})
	events := &eventLog{}
	removePanics := m.AddObserver(panics)
	removeEvents := m.AddObserver(events)
	cfg, err := m.Add(validConf())
	require.NoError(t, err)
	res := process(t, m, uafx.ActionEstablishConnectionsEnabled, cfg.Key())
	require.Equal(t, StateError, res.State)
	require.NoError(t, m.FlushObservers(context.Background()))
	require.NotEmpty(t, events.of(EventSetAdded))
	require.Eventually(t, func() bool { return len(events.transitions()) >= 1 }, 5*time.Second, time.Millisecond)
	require.Contains(t, logs.String(), "fxcm: an Observer panicked")

	removed := make(chan struct{})
	go func() {
		removePanics()
		removeEvents()
		close(removed)
	}()
	select {
	case <-removed:
	case <-time.After(10 * time.Second):
		t.Fatal("remove did not return")
	}
}
