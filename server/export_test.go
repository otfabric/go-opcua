// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// SetPubSubBeforeReconcile makes fn run in every CloseAndUpdate and
// UpdatePubSubConfiguration of s between reading the PubSub configuration
// and applying the update.
func SetPubSubBeforeReconcile(s *Server, fn func()) {
	s.ps.mu.Lock()
	m := s.ps.model
	s.ps.mu.Unlock()
	m.file.beforeReconcile = fn
}

// SetPubSubUpdateBefore sets the configuration a Revert of u reconciles to,
// for the error paths of a revert the runtime refuses.
func SetPubSubUpdateBefore(u *PubSubConfigurationUpdate, before *ua.PubSubConfigurationDataType) {
	u.before = before
}

// SetPubSubVersion sets the ConfigurationVersion of the PubSub configuration.
func SetPubSubVersion(s *Server, v uint32) { s.ps.version.Store(v) }

// SetTrustClock makes now the clock of the validation of certificates against
// the trust lists of push management of s, which has not been started.
func SetTrustClock(s *Server, now func() time.Time) { s.push.trustNow = now }

// RecheckChannels has s validate the client certificates of its channels.
func RecheckChannels(s *Server) { s.recheckChannels() }

// RecheckApplications has s validate the application certificates that are
// due at now.
func RecheckApplications(s *Server, now time.Time) { s.recheckApplications(now) }

// EventsNotRecorded is how many events an EventHistoryProvider of s panicked
// on or ended its goroutine for.
func EventsNotRecorded(s *Server) uint64 { return s.eventsNotRecorded.Load() }

// Settle waits until what s reported reached the event history and the
// SessionObserver.
func Settle(s *Server) { settle(s) }

// NodeReferences returns the References of n.
func NodeReferences(n *Node) []*ua.ReferenceDescription { return n.allRefs() }

// PubSubSettleMin is the least time between two attempts to settle the PubSub
// store.
const PubSubSettleMin = settleMin

// WithPubSubSettleClock makes clock the clock of the attempts to settle the
// PubSub store, so that a test runs them instead of waiting for them.
func WithPubSubSettleClock(clock Clock) Option {
	return func(c *serverConfig) error {
		c.settleClock = clock
		return nil
	}
}

// WithTestStop has stop called where a test holds an operation
// (serverConfig.testStop).
func WithTestStop(stop func(what string, n *ua.NodeID)) Option {
	return func(c *serverConfig) error {
		c.testStop = stop
		return nil
	}
}

// WorkerDecision returns what the decision of ctx, asked off a worker of the
// server, is for; "" for one asked on the worker of a request.
func WorkerDecision(ctx context.Context) string {
	what, _ := ctx.Value(workerDecisionKey{}).(string)
	return what
}
