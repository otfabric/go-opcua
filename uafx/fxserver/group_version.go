// SPDX-License-Identifier: MIT

package fxserver

import (
	"fmt"
	"math"
	"slices"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// The GroupVersion of a WriterGroup in its component record (Part 14
// §6.3.1.1.2): that of the layout with the DataSetWriters the records restore.
// A restart that restores them all ends with it; one that does not has another
// layout and gets a greater one (Part 4 §7.43).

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
// GroupVersion, which follows the layout.
func versionless(eo *ua.ExtensionObject) *ua.ExtensionObject {
	if eo == nil {
		return nil
	}
	if g, ok := eo.Value.(*ua.WriterGroupDataType); ok {
		return ua.NewExtensionObject(withGroupVersion(g, 0))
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

// recordVersion gives the configuration of cr, a record to write, the
// GroupVersion a restart begins with: one greater than that of the runtime if
// the group has DataSetWriters the restart does not restore.
func (s *staged) recordVersion(cr *compRecord) error {
	names, ok := s.restoredWriters(cr)
	if !ok {
		return nil
	}
	rt := s.p.c.srv.PubSub()
	id, _ := lookupComponent(rt, cr)
	g, err := rt.WriterGroupConfig(id)
	if err != nil || settingsOf(g) == nil || !slices.ContainsFunc(g.DataSetWriters, func(w *ua.DataSetWriterDataType) bool {
		x := names[w.Name]
		return x == nil || !s.active(x)
	}) {
		return nil
	}
	ms := settingsOf(g)
	if ms.GroupVersion == math.MaxUint32 {
		return fmt.Errorf("fxserver: the writer group %q of the connection %q without its DataSetWriters that are not restored: %w: %w",
			g.Name, cr.Path[0], pubsub.ErrGroupVersionExhausted, ua.StatusBadConfigurationError)
	}
	g.DataSetWriters, g.Enabled = nil, false
	cr.Config = ua.NewExtensionObject(withGroupVersion(g, ms.GroupVersion+1))
	return nil
}

// restoreVersions tells the runtime the layouts the GroupVersions of the records
// were used with, the DataSetWriters of endpoints that are not restored
// included: a WriterGroup the restore adds step by step, or not as it was, then
// has the GroupVersion of its record only with that layout.
func (p *persistence) restoreVersions() {
	p.mu.Lock()
	defer p.mu.Unlock()
	rt := p.c.srv.PubSub()
	s := p.begin()
	for _, k := range sortedKeys(s.comps) {
		cr := s.comps[k]
		names, ok := s.restoredWriters(cr)
		if !ok {
			continue
		}
		if _, live := lookupComponent(rt, cr); live {
			continue
		}
		if err := rt.RestoreGroupVersions(s.groupConfig(cr, names)); err != nil {
			p.c.log.Warn("uafx: the GroupVersion of a persisted WriterGroup is not restored", "connection", cr.Path[0], "group", cr.Path[1], "error", err)
		}
	}
}

// groupConfig returns the configuration with the WriterGroup of cr and its
// DataSetWriters alone. It is not valid if a component is missing.
func (s *staged) groupConfig(cr *compRecord, writers map[string]*compRecord) *ua.PubSubConfigurationDataType {
	var gg ua.WriterGroupDataType
	if g, ok := configValue(cr).(*ua.WriterGroupDataType); ok {
		gg = *g
	}
	var conn ua.PubSubConnectionDataType
	if c := componentConfig[ua.PubSubConnectionDataType](s, pubsub.KindConnection, cr.Path[0]); c != nil {
		conn = *c
	}
	gg.DataSetWriters = nil
	pds := map[string]*ua.PublishedDataSetDataType{}
	for _, n := range sortedKeys(writers) {
		if w, ok := configValue(writers[n]).(*ua.DataSetWriterDataType); ok {
			gg.DataSetWriters = append(gg.DataSetWriters, w)
			if d := componentConfig[ua.PublishedDataSetDataType](s, pubsub.KindPublishedDataSet, w.DataSetName); d != nil {
				pds[d.Name] = d
			}
		}
	}
	conn.WriterGroups, conn.ReaderGroups = []*ua.WriterGroupDataType{&gg}, nil
	cfg := &ua.PubSubConfigurationDataType{Connections: []*ua.PubSubConnectionDataType{&conn}}
	for _, n := range sortedKeys(pds) {
		cfg.PublishedDataSets = append(cfg.PublishedDataSets, pds[n])
	}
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
