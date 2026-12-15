// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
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
	return func() {
		ps.owed = slices.DeleteFunc(ps.owed, func(settled func() bool) bool { return settled() })
		publish := !ps.unsettled && !ps.broken && len(ps.owed) == 0 && ps.holds == 0 && ps.reserved == nil
		holds := c.Holds()
		c.End(publish)
		if !holds {
			ps.owed = nil // nothing waits for it
		}
		if ps.unsettled || ps.unnoted || len(ps.owed) > 0 || ps.settleSKS != nil {
			s.settlePubSubLater()
		} else {
			ps.wait = 0
		}
	}
}

// Unsettled is for a [PubSubConfigurationHook] that accepts the change and does
// not know whether its durable records have it, or owes them: the WriterGroups
// of the change do not publish, and its DataSetReaders do not receive, until
// settled, which the server calls in the PubSub transaction, returns true. A
// restart then never finds a GroupVersion below one that was published (Part 14
// §6.3.1.1.2, Part 4 §7.43).
func (ch *PubSubChange) Unsettled(settled func() bool) {
	if ch.owe != nil {
		ch.owe(settled)
	}
}

func (s *Server) owePubSub(settled func() bool) { s.ps.owed = append(s.ps.owed, settled) }

// HoldPubSubConfiguration keeps the WriterGroups that changes add, or whose
// DataSetWriters they change, from publishing, and the DataSetReaders they add
// from receiving, until release is called, for a change of several steps whose
// durable records are written at its end: the
// GroupVersions of the steps between are not used, and that of the end is
// durable before it is published. With a settled function they publish once
// it returns true, as with [PubSubChange.Unsettled]. The other components go
// on. It restores the configuration of [WithPubSubStore] first, and returns the
// error of that; ua.StatusBadNotSupported without PubSub, and [ErrStoreBusy]
// when a change in progress takes longer than [WithStoreWait]. release must be
// called outside of the PubSub transaction: it waits for a change in progress at
// most WithStoreWait and then releases in the background, once that ended
// (one called in the transaction stalls that long).
func (s *Server) HoldPubSubConfiguration() (release func(settled func() bool), err error) {
	if s.PubSub() == nil {
		return nil, ua.StatusBadNotSupported
	}
	if err := s.beginPubSub(context.Background()); err != nil {
		return nil, err
	}
	defer s.ps.txn.end()
	if err := s.restorePubSubLocked(); err != nil {
		return nil, err
	}
	s.ps.holds++
	var once sync.Once
	return func(settled func() bool) {
		once.Do(func() {
			// A change in progress is waited for at most WithStoreWait:
			// then the release is made in the background, once it ended.
			if s.beginPubSub(context.Background()) == nil {
				s.releaseHoldLocked(settled)
				return
			}
			go func() {
				s.ps.txn.hold()
				s.releaseHoldLocked(settled)
			}()
		})
	}, nil
}

// releaseHoldLocked releases a hold of HoldPubSubConfiguration and ends the
// PubSub transaction.
func (s *Server) releaseHoldLocked(settled func() bool) {
	defer s.ps.txn.end()
	s.ps.holds--
	defer s.beginPubSubChange()()
	if settled != nil {
		s.owePubSub(settled)
	}
}

// storedVersion is the GroupVersion that was published last of a WriterGroup of
// the store, and the layout it is of.
type storedVersion struct {
	version uint32
	layout  []byte
}

// storedVersions returns those of the WriterGroups of cfg, by the names of the
// connection and the group.
func storedVersions(cfg *ua.PubSubConfigurationDataType) map[[2]string]storedVersion {
	out := map[[2]string]storedVersion{}
	for _, c := range cfg.Connections {
		for _, g := range c.WriterGroups {
			if v := groupVersionOf(g); v != 0 {
				out[[2]string{c.Name, g.Name}] = storedVersion{version: v, layout: pubsub.StoredGroupLayout(g)}
			}
		}
	}
	return out
}

// mapWriterGroups returns cfg with f of its WriterGroups in place of them.
func mapWriterGroups(cfg *ua.PubSubConfigurationDataType, f func(conn string, g *ua.WriterGroupDataType) *ua.WriterGroupDataType) *ua.PubSubConfigurationDataType {
	out := *cfg
	out.Connections = nil
	for _, c := range cfg.Connections {
		cc := *c
		cc.WriterGroups = nil
		for _, g := range c.WriterGroups {
			cc.WriterGroups = append(cc.WriterGroups, f(c.Name, g))
		}
		out.Connections = append(out.Connections, &cc)
	}
	return &out
}

// persistedGroup is the WriterGroup g of the connection conn as it is stored,
// with the persisted ones of its DataSetWriters. Without all of them it has
// another layout after a restart than now: its GroupVersion is stored with the
// layout it is of, and the restart gets a greater one (§6.3.1.1.2, Part 4
// §7.43), which there must be: the GroupVersion is below limit. Until the runtime starts, the GroupVersion a restored group has got is
// not published, and it is stored with the one before.
func (s *Server) persistedGroup(conn string, g *ua.WriterGroupDataType, writers []*ua.DataSetWriterDataType, limit uint32) (*ua.WriterGroupDataType, error) {
	gg := *g
	if pubsub.StoredGroupLayout(g) != nil {
		gg = *pubsub.WithGroupLayout(g, nil) // a property of the store
	}
	gg.DataSetWriters = writers
	v := groupVersionOf(g)
	if r, ok := s.ps.reserved[[2]string{conn, g.Name}]; ok && r.version != v {
		gg.MessageSettings = withGroupVersion(g.MessageSettings, r.version)
		layout := r.layout
		if layout == nil {
			layout = []byte{} // that of the DataSetWriters then
		}
		return pubsub.WithGroupLayout(&gg, layout), nil
	}
	if v == 0 || len(writers) == len(g.DataSetWriters) {
		return &gg, nil
	}
	if v >= limit {
		return nil, fmt.Errorf("the writer group %q of the connection %q without its DataSetWriters that are not persisted: %w", g.Name, conn, pubsub.ErrGroupVersionExhausted)
	}
	rt := s.PubSub()
	cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, conn)
	gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, g.Name)
	_, layout, err := rt.GroupLayout(gid)
	return pubsub.WithGroupLayout(&gg, layout), err
}

// publishRestored ends the restore before the runtime starts. What the store does
// not hold of what the runtime then publishes is stored before: the
// configuration of an empty store (Part 14 §9.1.2: "The latest configuration shall
// be persisted"), and that of a restored one which is not the one it holds, with
// another GroupVersion of a WriterGroup for instance, with a greater
// ConfigurationVersion. The configuration is valid (storePubSubLocked, WithPubSub).
// If it cannot be stored the runtime does not start: no one has seen it.
func (s *Server) publishRestored(ctx context.Context) error {
	ps := &s.ps
	if err := s.beginPubSub(ctx); err != nil {
		return err
	}
	defer ps.txn.end()
	if ps.started {
		return nil
	}
	defer s.beginPubSubChange()()
	rt := s.PubSub()
	rt.FillNamespaces() // they are part of what is stored
	cfg := rt.Configuration()
	digest := s.pubsubDigest(cfg, nil)
	if s.cfg.pubsubStore == nil {
		ps.started, ps.shown = true, digest
		return nil
	}
	last := ps.storedVersion
	if last == 0 || digest != ps.stored.digest {
		version := max(versionTime(time.Now()), ps.version.Load())
		switch {
		case last == math.MaxUint32:
			return fmt.Errorf("server: pubsub: the configuration is not the stored one: %w: %w", ErrPubSubVersionExhausted, ua.StatusBadConfigurationError)
		case last != 0:
			version = nextPubSubVersion(last)
		}
		reserved := ps.reserved
		ps.reserved, ps.started = nil, true
		if err := s.storePubSubLocked(&PubSubChange{Context: ctx, Before: cfg, After: cfg, undo: true, version: version, digest: digest}); err != nil {
			ps.reserved, ps.started = reserved, false
			return err
		}
		last = version
	}
	ps.reserved, ps.started, ps.unsettled = nil, true, false
	s.setPubSubVersion(last, digest)
	return nil
}

// undoPubSub brings the runtime back to the configuration cfg, the one what
// says, with the top-level fields top. If that fails, the WriterGroups the change was of do not
// publish until another one stands. The caller holds the PubSub transaction.
func (s *Server) undoPubSub(what string, cfg *ua.PubSubConfigurationDataType, top *pubsubTop) {
	if err := s.withKeyServices(top, func() error { return reconcileTo(s.PubSub(), cfg) }); err != nil {
		s.ps.broken = true
		s.cfg.logger.Error("pubsub: restoring the configuration "+what+" failed", "error", err)
	}
}

// settlePubSubLocked makes the configuration of the runtime the one the store
// holds, by writing it (writePubSubLocked), after a change that the runtime undid
// and the store may have: one that was not committed, or a write with an unknown
// outcome. Until that succeeds the WriterGroups of the change do not publish: a
// restart could find the change in the store, with its GroupVersion. The caller
// holds the PubSub transaction.
func (s *Server) settlePubSubLocked(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	_ = s.writePubSubLocked(ctx) // logged, and tried again
}

// settlePubSubLater tries after a while to settle what is not, again and again
// until it succeeds. The caller holds the PubSub transaction.
func (s *Server) settlePubSubLater() {
	ps := &s.ps
	if ps.closed.Load() {
		return
	}
	ps.wait = min(max(2*ps.wait, settleMin), settleMax)
	stop := s.settleClock().AfterFunc(ps.wait, func() {
		ps.txn.hold() // in the background: no caller waits
		defer ps.txn.end()
		defer ps.backgroundWrite()()
		if ps.closed.Load() {
			return
		}
		defer s.beginPubSubChange()()
		if ps.unsettled || ps.unnoted {
			s.settlePubSubLocked(context.Background())
		}
		if ps.settleSKS != nil && ps.settleSKS() == nil {
			ps.settleSKS = nil
		}
	})
	if old := ps.settling.Swap(&stop); old != nil {
		(*old)()
	}
}

// settleClock is the clock of settlePubSubLater: the system clock, unless a
// test set another.
func (s *Server) settleClock() Clock {
	if c := s.cfg.settleClock; c != nil {
		return c
	}
	return systemClock{}
}
