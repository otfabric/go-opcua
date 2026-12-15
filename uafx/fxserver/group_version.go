// SPDX-License-Identifier: MIT

package fxserver

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// The GroupVersion of a WriterGroup in its component record (Part 14
// §6.3.1.1.2): the last one, with the layout it is of (pubsub.WithGroupLayout).
// A restart that ends with this layout keeps it, another one gets a greater one
// (Part 4 §7.43). The record is durable before the version is published: the
// hook writes it in the PubSub transaction of the change, and a call or a
// restore of several transactions holds the groups until its records are
// written (hold).

// settingsOf returns the MessageSettings of a UADP WriterGroup, nil for others.
func settingsOf(g *ua.WriterGroupDataType) *ua.UADPWriterGroupMessageDataType {
	if g.MessageSettings == nil {
		return nil
	}
	ms, _ := g.MessageSettings.Value.(*ua.UADPWriterGroupMessageDataType)
	return ms
}

// withGroupVersion returns a copy of the WriterGroup g with the GroupVersion v,
// g itself if it has none.
func withGroupVersion(g *ua.WriterGroupDataType, v uint32) *ua.WriterGroupDataType {
	ms := settingsOf(g)
	if ms == nil {
		return g
	}
	gg, eo, m := *g, *g.MessageSettings, *ms
	m.GroupVersion = v
	eo.Value = &m
	gg.MessageSettings = &eo
	return &gg
}

// versionless returns the configuration eo of a component without its
// GroupVersion, which follows the layout, and the layout.
func versionless(eo *ua.ExtensionObject) *ua.ExtensionObject {
	if eo == nil {
		return nil
	}
	if g, ok := eo.Value.(*ua.WriterGroupDataType); ok {
		return ua.NewExtensionObject(pubsub.WithGroupLayout(withGroupVersion(g, 0), nil))
	}
	return eo
}

// restoredWriters returns the records of the DataSetWriters that a restore adds
// to the WriterGroup of cr, which it adds too; nil for another component.
func (s *staged) restoredWriters(cr *compRecord) (names map[string]*compRecord, group bool) {
	if pubsub.ComponentKind(cr.Kind) != pubsub.KindWriterGroup || cr.Provenance != provCreated || cr.Removed || len(cr.Path) != 2 {
		return nil, false
	}
	names = map[string]*compRecord{}
	for _, x := range s.comps {
		if pubsub.ComponentKind(x.Kind) == pubsub.KindDataSetWriter && x.Provenance == provCreated && !x.Removed &&
			len(x.Path) == 3 && slices.Equal(x.Path[:2], cr.Path) && len(x.Refs) > 0 {
			names[x.Path[2]] = x
		}
	}
	return names, true
}

// checkVersion refuses the record cr of a WriterGroup with the last GroupVersion,
// that of a change that undoes another one with the last one of all, and a
// DataSetWriter that a restart does not restore: it has none for its layout.
func (s *staged) checkVersion(cr *compRecord) error {
	names, ok := s.restoredWriters(cr)
	if !ok {
		return nil
	}
	rt := s.p.c.srv.PubSub()
	id, _ := lookupComponent(rt, cr)
	g, _ := rt.WriterGroupConfig(id)
	limit := uint32(pubsub.LastGroupVersion)
	if s.undo {
		limit = math.MaxUint32
	}
	if g == nil || settingsOf(g) == nil || settingsOf(g).GroupVersion < limit {
		return nil
	}
	for _, w := range g.DataSetWriters {
		if x := names[w.Name]; x == nil || !s.active(x) {
			return fmt.Errorf("fxserver: the writer group %q of the connection %q without its DataSetWriters that are not restored: %w: %w",
				g.Name, cr.Path[0], pubsub.ErrGroupVersionExhausted, ua.StatusBadConfigurationError)
		}
	}
	return nil
}

// groupRecord returns the configuration g of the WriterGroup id as its record
// keeps it, with its GroupVersion and the layout.
func groupRecord(rt *pubsub.PubSub, id pubsub.ComponentID, g *ua.WriterGroupDataType) *ua.WriterGroupDataType {
	v, layout, _ := rt.GroupLayout(id)
	return pubsub.WithGroupLayout(withGroupVersion(g, v), layout)
}

// newerConfig returns the configuration cur of a component, or old that its
// record has if it is the same: a record of a WriterGroup that an earlier version
// wrote without the layout is written when it changes.
func newerConfig(old, cur *ua.ExtensionObject) *ua.ExtensionObject {
	o, ok1 := extensionValue(old).(*ua.WriterGroupDataType)
	g, ok2 := extensionValue(cur).(*ua.WriterGroupDataType)
	if !ok1 || !ok2 || pubsub.StoredGroupLayout(o) != nil || settingsOf(o) == nil || settingsOf(g) == nil ||
		settingsOf(o).GroupVersion != settingsOf(g).GroupVersion || !sameConfig(old, cur) {
		return cur
	}
	return old
}

func extensionValue(eo *ua.ExtensionObject) any {
	if eo == nil {
		return nil
	}
	return eo.Value
}

// keepVersions gives the records of WriterGroups that b writes the GroupVersions
// of the runtime: b brings records back, and not what was published since.
func (p *persistence) keepVersions(b fxstore.Batch) {
	rt := p.c.srv.PubSub()
	for k, v := range b.Puts {
		if !strings.HasPrefix(k, "pc/") {
			continue
		}
		cr, _ := decodeComponent(v)
		g, ok := configValue(cr).(*ua.WriterGroupDataType)
		if !ok {
			continue
		}
		id, live := lookupComponent(rt, cr)
		if !live {
			continue
		}
		cr.Config = ua.NewExtensionObject(groupRecord(rt, id, g))
		b.Puts[k], _ = encodeComponent(cr)
	}
}

// hold keeps the WriterGroups that the changes from now on are of from
// publishing until the function it returns is called and, with follow, the
// records of the components are durable. Without a store there are none to wait
// for.
func (c *Connections) hold() (release func(follow bool)) {
	p := c.pers
	if p == nil {
		return func(bool) {}
	}
	// It does not fail: EnableConnections restored the configuration of the
	// server.
	letGo, _ := c.srv.HoldPubSubConfiguration()
	return func(follow bool) {
		if !follow {
			letGo(nil)
			return
		}
		// Not while the store is fenced: what it owes is not in p yet.
		letGo(func() bool { return !p.fenced() && p.follow() == nil && !p.fenced() })
	}
}

// follow writes the records of the components that the runtime has changed.
func (p *persistence) follow() error {
	held := p.lockOwed()
	defer p.unlockOwed(held)
	s := p.begin()
	s.undo = true
	s.refresh()
	b, err := s.batch()
	if err != nil {
		p.c.log.Error("uafx: the records of PubSub components cannot be written; their WriterGroups do not publish", "error", err)
		return err
	}
	if b.Empty() {
		return nil
	}
	ctx, cancel := p.ctx()
	defer cancel()
	p.requireLocked(ctx, b, "uafx: the records of PubSub components are owed; the store is fenced until they are written")
	p.reload()
	return nil
}

// restoreVersions tells the runtime the layouts the GroupVersions of the records
// were used with: a WriterGroup the restore adds step by step, or not as it was,
// then has the GroupVersion of its record only with that layout. The records of
// WriterGroups the server restores are not needed: its store has them too.
func (p *persistence) restoreVersions() {
	p.mu.Lock()
	defer p.mu.Unlock()
	rt := p.c.srv.PubSub()
	s := p.begin()
	for _, k := range sortedKeys(s.comps) {
		cr := s.comps[k]
		g, ok := configValue(cr).(*ua.WriterGroupDataType)
		names, created := s.restoredWriters(cr)
		if !ok || !created {
			continue
		}
		if _, live := lookupComponent(rt, cr); live {
			continue
		}
		rt.RestoreGroupVersions(s.groupConfig(cr, g, names))
	}
}

// groupConfig returns the configuration with the WriterGroup g of the record cr
// and the DataSetWriters of its records alone, whose layout is that of a record
// an earlier version wrote.
func (s *staged) groupConfig(cr *compRecord, g *ua.WriterGroupDataType, writers map[string]*compRecord) *ua.PubSubConfigurationDataType {
	gg := *g
	gg.DataSetWriters = nil
	conn := ua.PubSubConnectionDataType{Name: cr.Path[0]}
	if c := componentConfig[ua.PubSubConnectionDataType](s, pubsub.KindConnection, cr.Path[0]); c != nil {
		conn = *c
	}
	cfg := &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{&conn}}
	for _, n := range sortedKeys(writers) {
		w, ok := configValue(writers[n]).(*ua.DataSetWriterDataType)
		if !ok {
			continue
		}
		gg.DataSetWriters = append(gg.DataSetWriters, w)
		if d := componentConfig[ua.PublishedDataSetDataType](s, pubsub.KindPublishedDataSet, w.DataSetName); d != nil {
			cfg.PublishedDataSets = append(cfg.PublishedDataSets, d)
		}
	}
	conn.WriterGroups, conn.ReaderGroups = []*ua.WriterGroupDataType{&gg}, nil
	return cfg
}

// componentConfig returns the configuration of the component of kind name: that
// of its record, or of the runtime, nil without one.
func componentConfig[T any](s *staged, kind pubsub.ComponentKind, name string) *T {
	for _, x := range s.comps {
		if pubsub.ComponentKind(x.Kind) == kind && slices.Equal(x.Path, []string{name}) && !x.Removed {
			v, _ := configValue(x).(*T)
			return v
		}
	}
	rt := s.p.c.srv.PubSub()
	id, _ := rt.Lookup(kind, pubsub.Root, name)
	eo, err := normalizedConfig(rt, kind, id)
	if err != nil {
		return nil
	}
	v, _ := eo.Value.(*T)
	return v
}
