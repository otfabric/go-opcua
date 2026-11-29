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
	ps.change = c
	return func() {
		ps.owed = slices.DeleteFunc(ps.owed, func(settled func() bool) bool { return settled() })
		publish := !ps.unsettled && !ps.broken && len(ps.owed) == 0 && ps.holds == 0 && ps.reserved == nil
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

// HoldPubSubConfiguration keeps the WriterGroups that changes add, or whose
// DataSetWriters they change, from publishing until release is called, for a
// change of several steps whose durable records are written at its end: the
// GroupVersions of the steps between are not used, and that of the end is
// durable before it is published. With a settled function they publish once
// it returns true, as with [PubSubChange.Unsettled]. The other WriterGroups go
// on. It restores the configuration of [WithPubSubStore] first, and returns the
// error of that; ua.StatusBadNotSupported without PubSub. release must be called
// outside of the PubSub transaction.
func (s *Server) HoldPubSubConfiguration() (release func(settled func() bool), err error) {
	if s.PubSub() == nil {
		return nil, ua.StatusBadNotSupported
	}
	s.ps.txn.Lock()
	defer s.ps.txn.Unlock()
	if err := s.restorePubSubLocked(); err != nil {
		return nil, err
	}
	s.ps.holds++
	var once sync.Once
	return func(settled func() bool) {
		once.Do(func() {
			s.ps.txn.Lock()
			defer s.ps.txn.Unlock()
			s.ps.holds--
			defer s.beginPubSubChange()()
			if settled != nil {
				s.owePubSub(settled)
			}
		})
	}, nil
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
// §7.43). Until the runtime starts, the GroupVersion a restored group has got is
// not published, and it is stored with the one before.
func (s *Server) persistedGroup(conn string, g *ua.WriterGroupDataType, writers []*ua.DataSetWriterDataType) (*ua.WriterGroupDataType, error) {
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
	if v == math.MaxUint32 {
		return nil, fmt.Errorf("the writer group %q of the connection %q without its DataSetWriters that are not persisted: %w", g.Name, conn, pubsub.ErrGroupVersionExhausted)
	}
	rt := s.PubSub()
	cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, conn)
	gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, g.Name)
	_, layout, err := rt.GroupLayout(gid)
	return pubsub.WithGroupLayout(&gg, layout), err
}

// publishRestored ends the restore when the runtime starts: the GroupVersions
// of the restored WriterGroups that have another one than the store are stored
// before they are published.
func (s *Server) publishRestored(ctx context.Context) {
	s.ps.txn.Lock()
	defer s.ps.txn.Unlock()
	reserved := s.ps.reserved
	if reserved == nil {
		return
	}
	defer s.beginPubSubChange()()
	s.ps.reserved = nil
	for k, v := range storedVersions(s.PubSub().Configuration()) {
		if r, ok := reserved[k]; ok && r.version != v.version {
			s.settlePubSubLocked(ctx)
			return
		}
	}
}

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
