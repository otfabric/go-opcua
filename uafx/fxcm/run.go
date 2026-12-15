// SPDX-License-Identifier: MIT

package fxcm

import (
	"context"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/internal/goid"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
)

// Run is one processing of one set: from transition 1 or 4 to transition 2
// or 3 (§6.9), of the Config of one Version, for one action.
type Run struct {
	id      RunID
	key     SetKey
	version uint32
	action  uafx.FxProcess
	done    chan struct{}
	result  *RunResult
	// tx is, with a Store, the set change this remove run journals
	// before its closes (design §6.2).
	tx *txPlan
}

// ID returns the id of the run, unique and increasing within its Manager.
func (r *Run) ID() RunID { return r.id }

// Key returns the set of the run.
func (r *Run) Key() SetKey { return r.key }

// Version returns the Version of the Config the run processes.
func (r *Run) Version() uint32 { return r.version }

// Action returns the action of the run: a value of FxProcessEnum,
// ActionReconcile, or ActionRemoveSet.
func (r *Run) Action() uafx.FxProcess { return r.action }

// Done is closed when the run has finished.
func (r *Run) Done() <-chan struct{} { return r.done }

// Wait waits for the end of the run and returns its result, or the error
// of ctx.
func (r *Run) Wait(ctx context.Context) (*RunResult, error) {
	select {
	case <-r.done:
		return r.result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// RunResult is what a finished run did.
type RunResult struct {
	// State is the state the set ended in, Ready or Error, and Transition
	// the transition that took it there (§6.9.2).
	State      State
	Transition Transition
	// Diagnostics are the ConnectionsDiagnostics after the run (§10.19).
	Diagnostics []*uafx.ConnectionDiagnostics
	// Failures are the failed operations, one per endpoint that failed.
	Failures []Failure
	// Created are the endpoints the run created or took, Closed those it
	// closed, Unresolved those whose ownership it could not decide (design
	// §5.4).
	Created    []EndpointRecord
	Closed     []EndpointRecord
	Unresolved []EndpointRecord
	// RolledBack is set when the run closed the endpoints of the set after
	// a failure (RollbackOnError, §6.8.2); RollbackComplete when every
	// close of the rollback succeeded.
	RolledBack       bool
	RollbackComplete bool
	// Adopted are the endpoints an establish run kept in place: proven
	// its own, of the configuration it processed and as configured
	// (design docs/design/uafx-persistent-connections.md §6.6), with a
	// Store.
	Adopted []EndpointRecord
}

// EventKind is the kind of an Event.
type EventKind int

// The kinds of Event.
const (
	// EventTransition: a set took Transition.
	EventTransition EventKind = iota + 1
	// EventCall: an EstablishConnections or CloseConnections call
	// returned; Method names it, Status is its outcome, Err a failure to
	// get one.
	EventCall
	// EventEndpoint: an endpoint was recorded, reclassified or forgotten
	// (Record; Closed when it was closed).
	EventEndpoint
	// EventSettle: Settle decided Record with Verdict.
	EventSettle
	// EventRetry: the set is processed again after Delay (RetryPolicy).
	EventRetry
	// EventMonitor: the monitor read a new Status of Record, or found it
	// gone (Err).
	EventMonitor
	// EventSetAdded: a set was added with Version 1 (Add, or ElementAdd of
	// Update).
	EventSetAdded
	// EventSetReplaced: a set was replaced by a new one of Version 1
	// (Replace, or ElementReplace of Update).
	EventSetReplaced
	// EventSetRemoved: a set was removed (Remove, or ElementRemove of
	// Update).
	EventSetRemoved
	// EventEditStarted: a set went into edit (StartEditing, §6.7.4).
	EventEditStarted
	// EventCommitted: the edit of a set was committed as Version
	// (CommitUpdates, §6.7.4).
	EventCommitted
	// EventEditEnded: the edit of a set ended without a commit
	// (DiscardUpdates, or its Lock went, §6.7.4).
	EventEditEnded
	// EventVerified: the verification of the records a Manager with a
	// Store loaded (design §6.4) decided Record (its new Class; Closed
	// when the record was dropped: its endpoint is absent or Foreign,
	// nothing was closed), or an attempt on the server at Address failed
	// (Err; Record nil).
	EventVerified
)

// Event is what an Observer receives.
type Event struct {
	Kind       EventKind
	Set        SetKey
	Run        RunID
	Transition Transition
	Method     string
	Address    string
	Status     ua.StatusCode
	Err        error
	Record     *EndpointRecord
	Closed     bool
	Verdict    Verdict
	Attempt    int
	// Version is the Version of the set after EventSetAdded,
	// EventSetReplaced and EventCommitted.
	Version uint32
	// Action is the action of the run of an EventTransition: the Action
	// of the processing events (§8.6 Table 114). ActionRemoveSet and
	// ActionReconcile are the runs of Remove and Reconcile.
	Action uafx.FxProcess
	// Connections are the Connections whose endpoints an EventCall
	// carried, each once, in the order of the call.
	Connections []string
	// CommandMask is the CommandMask of an EventCall of
	// EstablishConnections (§6.2.3).
	CommandMask uafx.FxCommandMask
	// Trace is the TraceContext of an EventCall with Options.TraceCalls:
	// the TraceId of the run and the SpanId of the SpanContext the call
	// passed (OPC 10000-26 §5.6.4, Part 81 §6.7.2). ParentSpanId and
	// ParentIdentifier are not set. Nil without Options.TraceCalls.
	Trace *ua.TraceContextDataType
	// Time is when an EventCall sent its request.
	Time time.Time
	// AuditEntryID is the AuditEntryId an EventCall passed, its own (Part
	// 81 §6.7.3.2; OPC 10000-4 §6.5.2).
	AuditEntryID string
	// ServerURI is the ApplicationUri of the server of an EventCall, empty
	// when it is not known (a Session that is no IdentifiedSession, without
	// Options.Store and a ServerURI of the ServerAddress), and Namespaces
	// its NamespaceArray.
	ServerURI  string
	Namespaces []string
	// ObjectID and MethodID are the AutomationComponent and the Method of
	// an EventCall, with their namespaceUri and serverIndex 0 (OPC 10000-5
	// §6.4.37).
	ObjectID, MethodID *ua.ExpandedNodeID
	// InputArguments are what an EventCall passed, with null values for credentials
	// such as the password of a broker, and OutputArguments what
	// it returned, nil without a response, in the namespaces of the server
	// (Namespaces). An Observer must not change them.
	InputArguments, OutputArguments []*ua.Variant
	// Failures are the failures of the run, on the EventTransition at its
	// end: one per endpoint that failed, with the first failure of the
	// endpoint, and those without a Connection (Part 81 §8.10, §8.11). On
	// an EventCall of CloseConnections they are the errors the call
	// returned: one per endpoint, also of an endpoint that failed before
	// and of a rollback. Bad_NodeIdUnknown, of an endpoint that does not
	// exist and so is closed, is none.
	Failures []RunFailure
	// StateChanges are the Connections of the set whose ConnectionState
	// (§10.20) changed, with Options.Monitor: on an Event with a Record
	// (the Connection of the Record) and on an EventTransition (every
	// Connection). Each change is in one Event (Part 81 §6.8.2).
	StateChanges []ConnectionStateChange

	// flush is closed when the Event is delivered: a marker of
	// FlushObservers, given to no Observer.
	flush chan struct{}
}

// ConnectionStateChange is a change of the ConnectionState of a Connection.
// A Connection that was not reported before was NotEstablished.
type ConnectionStateChange struct {
	Connection string
	From, To   uafx.ConnectionState
}

// Observer receives the Events of a Manager: transitions, calls, endpoints,
// settles, retries and monitor findings (design §4.3; the facts a
// ConnectionManagerLog of fxserver records, CM-8). The Observers are called
// on one goroutine of the Manager, in the order of the Events, with no lock
// of the Manager held; the Events wait in a queue of observerQueue, and one
// that does not fit is dropped and counted (ObserverStats). A slow Observer
// delays the others, and makes all of them lose the Events that do not fit
// (a ConnectionManager of fxserver then synchronizes its sets again). A panic of Observe is recovered and logged at
// Error level with the type of its value: it changes nothing the Manager
// does, and the other Observers get the Event. Close delivers the queued
// Events, waiting at most the CallTimeout.
type Observer interface {
	Observe(Event)
}

// ObserverFunc is an Observer.
type ObserverFunc func(Event)

// Observe implements Observer.
func (f ObserverFunc) Observe(e Event) { f(e) }

// canceled is a context that is done.
var canceled = func() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}()

// observerQueue is the number of Events that wait for the Observers.
const observerQueue = 256

// AddObserver adds an Observer besides Options.Observer, for example the
// address space of a server that exposes the Manager. remove removes it: it
// waits for a call of the Observer in progress, at most the CallTimeout,
// and the Observer receives no Event after that call. Called by an
// Observer, remove returns at once.
func (m *Manager) AddObserver(o Observer) (remove func()) {
	m.obs.mu.Lock()
	defer m.obs.mu.Unlock()
	m.obs.next++
	n := m.obs.next
	if m.obs.list == nil {
		m.obs.list = map[int]Observer{}
	}
	m.obs.list[n] = o
	return func() {
		m.obs.mu.Lock()
		delete(m.obs.list, n)
		var wait chan struct{}
		if m.obs.calling == n && goid.ID() != m.obs.laneID.Load() {
			wait = m.obs.callDone
		}
		m.obs.mu.Unlock()
		if wait == nil {
			return
		}
		t := time.NewTimer(m.opts.CallTimeout)
		defer t.Stop()
		select {
		case <-wait:
		case <-t.C:
			m.log.Warn("fxcm: remove of an Observer stopped waiting for its call in progress", "timeout", m.opts.CallTimeout)
		}
	}
}

// ObserverStats are the counters of the queue of the Observers.
type ObserverStats struct {
	Delivered uint64 // Events handed to the Observers
	Dropped   uint64 // Events that did not fit in the queue, or came after Close
}

// ObserverStats returns the counters of the queue of the Observers.
func (m *Manager) ObserverStats() ObserverStats {
	// The lane counts a marker once delivered, after flushes counted it:
	// read the lane first, and never go below zero in between.
	st := m.obs.lane.Stats()
	delivered := st.Delivered - min(st.Delivered, m.obs.flushes.Load())
	return ObserverStats{Delivered: delivered, Dropped: st.Dropped}
}

func (m *Manager) observe(e Event) {
	e.StateChanges = m.stateChanges(e)
	m.log.Debug("fxcm", "kind", e.Kind, "set", e.Set.String(), "run", e.Run, "transition", e.Transition,
		"method", e.Method, "address", e.Address, "status", e.Status, "error", e.Err)
	if m.opts.Observer == nil && !m.hasObservers() {
		return
	}
	if !m.obs.lane.Push(e, 0) {
		m.log.Warn("fxcm: an Event did not fit in the queue of the Observers and is dropped", "kind", e.Kind)
	}
}

// hasObservers reports whether an Observer was added.
func (m *Manager) hasObservers() bool {
	m.obs.mu.Lock()
	defer m.obs.mu.Unlock()
	return len(m.obs.list) > 0
}

// FlushObservers waits until the Observers have received the Events the
// Manager reported before it was called, at most until ctx ends. Called by
// an Observer, or after Close, it returns at once.
func (m *Manager) FlushObservers(ctx context.Context) error {
	if goid.ID() == m.obs.laneID.Load() {
		return nil
	}
	done := make(chan struct{})
	for !m.obs.lane.Offer(Event{flush: done}, 0) {
		if m.obs.closed.Load() {
			return nil
		}
		t := time.NewTimer(time.Millisecond) // the queue is full
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// deliverEvent calls the Observers with e, on the lane, without a lock.
func (m *Manager) deliverEvent(e Event) {
	m.obs.laneID.Store(goid.ID())
	if e.flush != nil {
		m.obs.flushes.Add(1)
		close(e.flush)
		return
	}
	if m.opts.Observer != nil {
		m.callObserver(m.opts.Observer, e)
	}
	m.obs.mu.Lock()
	keys := slices.Sorted(maps.Keys(m.obs.list))
	m.obs.mu.Unlock()
	for _, n := range keys {
		m.obs.mu.Lock()
		o, ok := m.obs.list[n]
		if ok {
			m.obs.calling, m.obs.callDone = n, make(chan struct{})
		}
		m.obs.mu.Unlock()
		if !ok {
			continue // removed meanwhile
		}
		m.callAdded(o, e)
	}
}

// callAdded calls o, an Observer of AddObserver, and then lets a remove of
// it that waits go on.
func (m *Manager) callAdded(o Observer, e Event) {
	defer func() {
		m.obs.mu.Lock()
		close(m.obs.callDone)
		m.obs.calling, m.obs.callDone = 0, nil
		m.obs.mu.Unlock()
	}()
	m.callObserver(o, e)
}

// closeObservers delivers the queued Events, waiting at most the
// CallTimeout.
func (m *Manager) closeObservers() {
	m.obs.closed.Store(true)
	if goid.ID() == m.obs.laneID.Load() {
		// Close of an Observer: the lane delivers the rest when it returns.
		_ = m.obs.lane.Close(canceled)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.opts.CallTimeout)
	defer cancel()
	if err := m.obs.lane.Close(ctx); err != nil {
		m.log.Error("fxcm: the Observers did not take the queued Events before Close gave up", "error", err)
	}
}

// callObserver calls o with e and recovers a panic of it. One that ends the
// goroutine (runtime.Goexit) is logged; the lane goes on on another.
func (m *Manager) callObserver(o Observer, e Event) {
	returned := false
	defer func() {
		if r := recover(); r != nil {
			m.log.Error("fxcm: an Observer panicked", "kind", e.Kind, "panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
		} else if !returned {
			m.log.Error("fxcm: an Observer ended its goroutine (runtime.Goexit)", "kind", e.Kind)
		}
	}()
	o.Observe(e)
	returned = true
}
