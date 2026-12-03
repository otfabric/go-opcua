// SPDX-License-Identifier: MIT

// Package fixture is what the fixtures of TestSecurityEventsGuardFixtures
// share: a server with an observer queue, in the shape of package server.
// It is parsed and type-checked by the test, never compiled.
package fixture

import "context"

type SecurityEvent struct {
	Kind string
	Keys SecurityKeys
}

type SecurityKeys struct{ Connection uint32 }

type Observer interface{ ObserveSecurity(SecurityEvent) }

type queue[T any] struct{ ch chan T }

func (q *queue[T]) Push(e T) bool { return q != nil }

type options struct {
	securityObserver Observer
	responses        bool
}

type broker struct{ channelSecurity func(conn uint32) }

type Server struct {
	secq *queue[SecurityEvent]
	cfg  options
	cb   broker
}

type requestObs struct {
	srv  *Server
	keys SecurityKeys
}

type requestObsKey struct{}

// security pushes e: an emitter by its signature, guarded by its callers.
func (s *Server) security(e SecurityEvent) { s.secq.Push(e) }

func requestObsOf(ctx context.Context) *requestObs {
	o, _ := ctx.Value(requestObsKey{}).(*requestObs)
	return o
}

func work() {}
