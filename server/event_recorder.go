// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// eventClass is what an event is to the event history and to the event
// queues of the monitored items: whose events displace whose.
type eventClass uint8

const (
	// classOrdinary: an event that is not an audit event.
	classOrdinary eventClass = iota
	// classAudit: an audit event.
	classAudit
	// classUnauth: an audit event of a request that a client made before it
	// authenticated (preauth_audit.go).
	classUnauth
	// classSummary: a summary of those that were not audited one by one.
	classSummary
	numEventClasses
)

// recorderCapacity is how many events of each class wait for the event
// history at most. They are limits of this library.
var recorderCapacity = [numEventClasses]int{
	classOrdinary: 1024,
	classAudit:    1024,
	classUnauth:   256,
	classSummary:  64,
}

// recorderOrder is the order in which the waiting events of the classes are
// recorded: the summaries and the audit events first.
var recorderOrder = [numEventClasses]eventClass{classSummary, classAudit, classOrdinary, classUnauth}

// eventHistoryCallBound is how long the recorder waits for a call of an
// EventHistoryProvider of the application before it abandons it.
const eventHistoryCallBound = 5 * time.Second

// pendingEvent is an event that waits for the event history.
type pendingEvent struct {
	p        EventHistoryProvider
	notifier *ua.NodeID
	he       *HistoricalEvent
	class    eventClass
}

// eventRecorder hands the events of the server to the event history, on a
// goroutine of its own and never on the goroutine that reported the event: a
// connection, the request dispatcher, a subscription. The events wait in a
// bounded queue for each class; one that finds its queue full is not recorded
// and is counted (LimitEventNotRecorded, LimitSecurityEventLost). There is at
// most one goroutine; it starts when an event waits and ends when none does.
//
// The library's Historian is called on that goroutine. An EventHistoryProvider
// of the application is called on a goroutine of each call, which the
// recorder waits for at most eventHistoryCallBound: then it abandons the call
// (LimitEventHistoryAbandoned) and goes on with the next event. It does not
// start a call while an abandoned one has not returned, so that there is never
// more than one: the goroutines stay two at most, and the queues take what the
// provider cannot.
type eventRecorder struct {
	s     *Server
	bound time.Duration

	// mu guards q, running and idle. It is a leaf lock.
	mu      sync.Mutex
	q       [numEventClasses][]pendingEvent
	running bool
	// idle is closed when the goroutine has ended with nothing left.
	idle chan struct{}

	// abandoned is closed when the abandoned call returns; nil without one.
	// Only the goroutine of the recorder uses it.
	abandoned <-chan struct{}
}

// recorder returns the event recorder of the server, made at the first use.
func (s *Server) recorder() *eventRecorder {
	s.recorderOnce.Do(func() {
		s.events = &eventRecorder{s: s, bound: eventHistoryCallBound}
	})
	return s.events
}

// add queues e. It never blocks and calls no code of the application. An
// event that does not fit is counted.
func (r *eventRecorder) add(e pendingEvent) {
	r.mu.Lock()
	if len(r.q[e.class]) >= recorderCapacity[e.class] {
		r.mu.Unlock()
		r.s.eventLost(e.class)
		return
	}
	r.q[e.class] = append(r.q[e.class], e)
	start := !r.running
	if start {
		r.running = true
		r.idle = make(chan struct{})
	}
	r.mu.Unlock()
	if start {
		go r.run()
	}
}

// next takes the next event to record, or reports false, and that the
// goroutine ends, when none waits.
func (r *eventRecorder) next() (pendingEvent, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range recorderOrder {
		if q := r.q[c]; len(q) > 0 {
			e := q[0]
			q[0] = pendingEvent{}
			r.q[c] = q[1:]
			return e, true
		}
	}
	r.running = false
	close(r.idle)
	return pendingEvent{}, false
}

// run records the events that wait.
func (r *eventRecorder) run() {
	for {
		e, ok := r.next()
		if !ok {
			return
		}
		r.record(e)
	}
}

// record hands e to its provider.
func (r *eventRecorder) record(e pendingEvent) {
	if h, own := e.p.(*Historian); own {
		// One it has no place for is lost: counted, the audit events apart.
		if !h.recordEvent(e.notifier, e.he) {
			r.s.eventLost(e.class)
		}
		return
	}
	if r.abandoned != nil {
		<-r.abandoned
		r.abandoned = nil
	}
	done := make(chan struct{})
	go r.s.recordEvent(e, done)
	t := time.NewTimer(r.bound)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		r.abandoned = done
		r.s.limitHit(limEventHistoryAbandoned, "", 1)
		r.s.cfg.logger.Error("the EventHistoryProvider did not return in time: the call is abandoned, and no other is made until it returns",
			"provider", fmt.Sprintf("%T", e.p), "notifier", e.notifier, "event_type", e.he.EventType(), "bound", r.bound)
	}
}

// wait waits until no event waits and the goroutine has ended, or ctx is
// done; it reports whether it was the former.
func (r *eventRecorder) wait(ctx context.Context) bool {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return true
	}
	idle := r.idle
	r.mu.Unlock()
	select {
	case <-idle:
		return true
	case <-ctx.Done():
		return false
	}
}

// waiting returns how many events wait.
func (r *eventRecorder) waiting() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, q := range r.q {
		n += len(q)
	}
	return n
}

// closeEvents waits for the events that wait to be recorded, at most
// eventHistoryCallBound, when the server closes.
func (s *Server) closeEvents() {
	r := s.events
	if r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), eventHistoryCallBound)
	defer cancel()
	r.wait(ctx)
}

// eventLost counts an event of class c that did not reach the event history:
// an audit event as LimitSecurityEventLost, another as LimitEventNotRecorded.
func (s *Server) eventLost(c eventClass) {
	if c == classOrdinary {
		s.limitHit(limEventNotRecorded, "", 1)
		return
	}
	s.limitHit(limSecurityEventLost, "", 1)
}

// recordEvent hands e to its provider, which is application code that the
// event, an audit event among them, must not depend on: a provider that
// panics or ends its goroutine (runtime.Goexit) loses that event only. The
// loss is logged at Error with the provider and counted. done is closed when
// it returns.
func (s *Server) recordEvent(e pendingEvent, done chan<- struct{}) {
	returned := false
	defer close(done)
	defer func() {
		r := recover()
		switch {
		case r != nil:
			s.eventsNotRecorded.Add(1)
			s.eventLost(e.class)
			logPanic(s.cfg.logger, "recording an event in the event history", r,
				"provider", fmt.Sprintf("%T", e.p), "notifier", e.notifier, "event_type", e.he.EventType())
		case !returned:
			s.eventsNotRecorded.Add(1)
			s.eventLost(e.class)
			s.cfg.logger.Error("the EventHistoryProvider ended its goroutine (runtime.Goexit) recording an event: the event is not recorded",
				"provider", fmt.Sprintf("%T", e.p), "notifier", e.notifier, "event_type", e.he.EventType())
		}
	}()
	e.p.RecordEvent(e.notifier, e.he)
	returned = true
}

// classOf returns the class of event, whose HistoricalEvent is he (nil for
// none).
func classOf(event *BaseEvent, he *HistoricalEvent) eventClass {
	switch {
	case event.class != classOrdinary:
		return event.class
	case event.audit, he != nil && he.Audit:
		return classAudit
	}
	return classOrdinary
}
