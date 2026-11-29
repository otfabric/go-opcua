// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The GroupVersions of the WriterGroups in the PubSub transaction (Part 14
// §6.3.1.1.2, Part 4 §7.43). The runtime has them and changes them with the
// layouts; the server sees to it that no one knows a version before it stands:
// while a change is in progress the runtime holds back the groups it affects
// (pubsub.Change), and the PubSubConfiguration file and the GroupVersion
// Properties are those before it. The change is stored with the versions and
// only then ends. One that is refused is undone before it ends and leaves the
// versions as they were.

// ErrPubSubOutcomeUnknown is wrapped by an error of a
// [PubSubConfigurationStore] after which the store may hold the configuration
// of the write or the one before.
var ErrPubSubOutcomeUnknown = errors.New("server: it is not known whether the PubSub configuration was stored")

// settleTimeout bounds an attempt to find out what the store holds, settleMin
// and settleMax the time between two.
const (
	settleTimeout = 10 * time.Second
	settleMin     = time.Second
	settleMax     = 30 * time.Second
)

// beginPubSubChange begins a change of the configuration, which the returned
// function ends. The caller holds the PubSub transaction.
func (s *Server) beginPubSubChange() func() {
	c := s.PubSub().BeginChange()
	s.ps.change = c
	return func() { c.End(!s.ps.unsettled && !s.ps.broken) }
}

// undoPubSub brings the runtime back to the configuration cfg, as that of a
// change stays what. If that fails, the WriterGroups the change was of do not
// publish until another one stands. The caller holds the PubSub transaction.
func (s *Server) undoPubSub(what string, cfg *ua.PubSubConfigurationDataType) {
	if err := reconcileTo(s.PubSub(), cfg); err != nil {
		s.ps.broken = true
		s.cfg.logger.Error("pubsub: restoring the configuration "+what+" failed", "error", err)
	}
}

// settlePubSubLocked makes the configuration of the runtime the one the store
// holds after a write with an unknown outcome, by writing it. Until that
// succeeds the WriterGroups of the change, which the runtime undid, do not
// publish: a restart could find the change in the store, with its
// GroupVersion. The caller holds the PubSub transaction.
func (s *Server) settlePubSubLocked(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, settleTimeout)
	defer cancel()
	cfg := s.PubSub().Configuration()
	err := s.storePubSubLocked(&PubSubChange{Context: ctx, Before: cfg, After: cfg, version: s.ps.version.Load()})
	s.ps.unsettled = err != nil
	return err == nil
}

// settlePubSubLater repeats settlePubSubLocked after wait until it succeeds or
// another change was stored.
func (s *Server) settlePubSubLater(wait time.Duration) {
	if s.ps.closed.Load() {
		return
	}
	t := time.AfterFunc(wait, func() {
		s.ps.txn.Lock()
		defer s.ps.txn.Unlock()
		if !s.ps.unsettled || s.ps.closed.Load() {
			return
		}
		defer s.beginPubSubChange()()
		if !s.settlePubSubLocked(context.Background()) {
			s.settlePubSubLater(min(2*wait, settleMax))
		}
	})
	if old := s.ps.settling.Swap(t); old != nil {
		old.Stop()
	}
}
