// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"slices"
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
	ps := &s.ps
	c := s.PubSub().BeginChange()
	ps.change = c
	return func() {
		ps.owed = slices.DeleteFunc(ps.owed, func(settled func() bool) bool { return settled() })
		publish := !ps.unsettled && !ps.broken && len(ps.owed) == 0
		holds := c.Holds()
		c.End(publish)
		switch {
		case publish || !holds:
			ps.unsettled, ps.owed, ps.wait = false, nil, 0
		case ps.unsettled || len(ps.owed) > 0:
			s.settlePubSubLater()
		}
	}
}

// Unsettled is for a [PubSubConfigurationHook] that accepts the change and does
// not know whether its durable records have it, or owes them: the WriterGroups
// of the change do not publish until settled, which the server calls in the
// PubSub transaction, returns true. A restart then never finds a GroupVersion
// below one that was published (Part 14 §6.3.1.1.2, Part 4 §7.43).
func (ch *PubSubChange) Unsettled(settled func() bool) {
	if ch.owe != nil {
		ch.owe(settled)
	}
}

func (s *Server) owePubSub(settled func() bool) { s.ps.owed = append(s.ps.owed, settled) }

// undoPubSub brings the runtime back to the configuration cfg, the one what
// says. If that fails, the WriterGroups the change was of do not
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
func (s *Server) settlePubSubLocked(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, settleTimeout)
	defer cancel()
	cfg := s.PubSub().Configuration()
	err := s.storePubSubLocked(&PubSubChange{Context: ctx, Before: cfg, After: cfg, version: s.ps.version.Load()})
	s.ps.unsettled = err != nil
}

// settlePubSubLater tries after a while to end what holds WriterGroups back,
// again and again until it succeeds. The caller holds the PubSub transaction.
func (s *Server) settlePubSubLater() {
	ps := &s.ps
	if ps.closed.Load() {
		return
	}
	ps.wait = min(max(2*ps.wait, settleMin), settleMax)
	t := time.AfterFunc(ps.wait, func() {
		ps.txn.Lock()
		defer ps.txn.Unlock()
		if ps.closed.Load() {
			return
		}
		defer s.beginPubSubChange()()
		if ps.unsettled {
			s.settlePubSubLocked(context.Background())
		}
	})
	if old := ps.settling.Swap(t); old != nil {
		old.Stop()
	}
}
