// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"log/slog"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-opcua/internal/callback"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/internal/testutil/cleanup"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// TestMonitorDropsObservationAcrossRun: a Status the monitor read while a
// run started and ended on the set may predate what the run did: it is
// dropped, not recorded, and the record is neither marked nor deleted as
// gone (no Reestablish either), although the record and the set look
// unchanged when the read returns.
func TestMonitorDropsObservationAcrossRun(t *testing.T) {
	t.Parallel()
	events := make(chan Event, 16)
	m, err := New(Options{Dialer: offline{}, ApplicationURI: cmURI, Retry: &RetryPolicy{},
		Monitor: &MonitorOptions{Reestablish: true}, Observer: ObserverFunc(func(e Event) { events <- e })})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = m.Close() })

	addr := ServerAddress{Address: "opc.tcp://peer:4840"}
	fe := ua.NewStringNodeID(1, "fe")
	r := &record{EndpointRecord: EndpointRecord{FunctionalEntity: fe, Name: "E", NodeID: ua.NewStringNodeID(1, "e"), Class: KnownOwned}, addr: addr}
	k := recordKey(addr, fe, "E")
	s := &set{records: map[string]*record{k: r}, lastEstablish: new(uafx.FxProcess)}

	// The read races a run: one starts and ends while it is out.
	m.statusOf = func(context.Context, *record) (uafx.ConnectionEndpointStatus, bool, error) {
		s.mu.Lock()
		s.current = NewPendingRun()
		s.runs++
		s.current = nil
		s.mu.Unlock()
		return 0, false, nil // gone, as read before the run
	}
	m.monitorSet(context.Background(), s, addr)
	s.mu.Lock()
	require.Same(t, r, s.records[k], "the record is not deleted")
	require.False(t, r.monitored, "nor marked")
	s.mu.Unlock()
	select {
	case e := <-events:
		t.Fatalf("an event of a dropped observation: %+v", e)
	default:
	}

	// Without a run: the observation stands.
	m.statusOf = func(context.Context, *record) (uafx.ConnectionEndpointStatus, bool, error) {
		return uafx.ConnectionEndpointOperational, true, nil
	}
	m.monitorSet(context.Background(), s, addr)
	s.mu.Lock()
	require.True(t, r.monitored)
	require.Equal(t, uafx.ConnectionEndpointOperational, r.state)
	s.mu.Unlock()
	require.Equal(t, EventMonitor, (<-events).Kind)
}

// TestMonitorOtherServers: a server that does not answer delays neither the
// endpoints of the same set on another server nor those of other sets, and is
// not asked again before it answered.
func TestMonitorOtherServers(t *testing.T) {
	t.Parallel()
	events := make(chan Event, 16)
	m, err := New(Options{Dialer: offline{}, ApplicationURI: cmURI, Observer: ObserverFunc(func(e Event) { events <- e })})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = m.Close() })
	m.opts.Monitor = &MonitorOptions{} // without its goroutine
	stalled, answering := ServerAddress{Address: "opc.tcp://stalled:4840"}, ServerAddress{Address: "opc.tcp://answering:4840"}
	fe := ua.NewStringNodeID(1, "fe")
	add := func(in, name string, addr ServerAddress) {
		key := SetKey{Name: in}
		s := m.sets[keyString(key)]
		if s == nil {
			s = &set{cfg: &Config{key: key}, records: map[string]*record{}}
			m.sets[keyString(key)] = s
		}
		s.records[recordKey(addr, fe, name)] = &record{EndpointRecord: EndpointRecord{Set: key, FunctionalEntity: fe, Name: name,
			NodeID: ua.NewStringNodeID(1, name), Class: KnownOwned}, addr: addr}
	}
	add("One", "1", stalled)
	add("One", "2", answering)
	add("Two", "3", answering)

	asked, release := make(chan struct{}, 16), make(chan struct{})
	m.statusOf = func(ctx context.Context, r *record) (uafx.ConnectionEndpointStatus, bool, error) {
		if r.addr == stalled {
			asked <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return 0, false, ctx.Err()
			}
		}
		return uafx.ConnectionEndpointReady, true, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	idle := func(addr ServerAddress) bool {
		m.monitorMu.Lock()
		defer m.monitorMu.Unlock()
		return !m.monitored[addr]
	}
	next := func() string {
		select {
		case e := <-events:
			return e.Record.Name
		case <-ctx.Done():
			return "nothing"
		}
	}
	for range 2 {
		m.monitorOnce(ctx)
		require.ElementsMatch(t, []string{"2", "3"}, []string{next(), next()})
		require.Eventually(t, func() bool { return idle(answering) }, 10*time.Second, time.Millisecond)
	}
	<-asked
	require.Empty(t, asked, "asked once")
	close(release)
	require.Equal(t, "1", next())
	require.Eventually(t, func() bool { return idle(stalled) }, 10*time.Second, time.Millisecond)
	m.monitorOnce(ctx)
	require.ElementsMatch(t, []string{"1", "2", "3"}, []string{next(), next(), next()})
}

// TestStateChanges: an Event with a Record has the change of its Connection
// only, an EventTransition those of every Connection, each once; the others
// and a Manager that does not monitor have none (§6.8.2).
func TestStateChanges(t *testing.T) {
	t.Parallel()
	m, err := New(Options{Dialer: offline{}, ApplicationURI: cmURI})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = m.Close() })
	key := SetKey{Name: "S"}
	s := &set{cfg: &Config{key: key}, records: map[string]*record{}}
	m.sets[keyString(key)] = s
	m.opts.Monitor = &MonitorOptions{} // without its goroutine
	rec := func(conn string, st uafx.ConnectionEndpointStatus) *EndpointRecord {
		r := &record{EndpointRecord: EndpointRecord{Set: key, Endpoint: EndpointRef{Connection: conn, Endpoint: 1},
			NodeID: ua.NewStringNodeID(1, conn), Class: KnownOwned}, monitored: true, state: st}
		s.records[conn] = r
		return &r.EndpointRecord
	}
	for _, n := range []string{"A", "B"} {
		s.cfg.conns = append(s.cfg.conns, &connection{name: n, endpoints: []*endpoint{{number: 1}}})
	}
	a := rec("A", uafx.ConnectionEndpointReady)
	rec("B", uafx.ConnectionEndpointOperational)
	require.Empty(t, m.stateChanges(Event{Kind: EventCall, Set: key}))
	require.Empty(t, m.stateChanges(Event{Kind: EventTransition, Set: SetKey{Name: "Gone"}}))
	require.Equal(t, []ConnectionStateChange{{"A", uafx.ConnectionNotEstablished, uafx.ConnectionReady}}, m.stateChanges(Event{Kind: EventMonitor, Set: key, Record: a}))
	require.Equal(t, []ConnectionStateChange{{"B", uafx.ConnectionNotEstablished, uafx.ConnectionOperational}}, m.stateChanges(Event{Kind: EventTransition, Set: key}))
	require.Empty(t, m.stateChanges(Event{Kind: EventTransition, Set: key}))
	m.opts.Monitor = nil
	rec("A", uafx.ConnectionEndpointError)
	require.Empty(t, m.stateChanges(Event{Kind: EventTransition, Set: key}))
}

// TestMonitorObserverExits: a server whose finding an Observer ended the
// goroutine of (runtime.Goexit) is monitored again; the Observer's call is
// logged.
func TestMonitorObserverExits(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	var exits atomic.Bool
	exits.Store(true)
	found := make(chan struct{}, 16)
	m, err := New(Options{Dialer: offline{}, ApplicationURI: cmURI, Logger: slog.New(callback.SyncHandler{Handler: slog.NewTextHandler(logs, nil)}),
		Observer: ObserverFunc(func(e Event) {
			if e.Kind != EventMonitor {
				return
			}
			found <- struct{}{}
			if exits.Load() {
				runtime.Goexit()
			}
		})})
	require.NoError(t, err)
	cleanup.Register(t, func() { _ = m.Close() })
	m.opts.Monitor = &MonitorOptions{} // without its goroutine
	addr, fe, key := ServerAddress{Address: "opc.tcp://peer:4840"}, ua.NewStringNodeID(1, "fe"), SetKey{Name: "One"}
	m.sets[keyString(key)] = &set{cfg: &Config{key: key}, records: map[string]*record{
		recordKey(addr, fe, "E"): {EndpointRecord: EndpointRecord{Set: key, FunctionalEntity: fe, Name: "E",
			NodeID: ua.NewStringNodeID(1, "e"), Class: KnownOwned}, addr: addr},
	}}
	m.statusOf = func(context.Context, *record) (uafx.ConnectionEndpointStatus, bool, error) {
		return uafx.ConnectionEndpointOperational, true, nil
	}
	idle := func() bool {
		m.monitorMu.Lock()
		defer m.monitorMu.Unlock()
		return !m.monitored[addr]
	}
	ctx := context.Background()
	m.monitorOnce(ctx)
	<-found
	require.Eventually(t, idle, 10*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "fxcm: an Observer ended its goroutine") }, 10*time.Second, time.Millisecond)
	exits.Store(false)
	m.monitorOnce(ctx)
	<-found
	require.Eventually(t, idle, 10*time.Second, time.Millisecond)
}
