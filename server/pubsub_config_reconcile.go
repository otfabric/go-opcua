// SPDX-License-Identifier: MIT

package server

import (
	"errors"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// reconcilePubSub brings the runtime back to configuration want, one it had
// before or the store has, with reconcilePubSubRecord. A WriterGroup with the
// GroupVersion and the layout of want keeps running; one whose GroupVersion in
// want is below one that was used since has a greater one (Part 4 §7.43).
func reconcilePubSub(rt *pubsub.PubSub, want *ua.PubSubConfigurationDataType) error {
	c := rt.BeginUndo()
	defer c.End(true)
	if err := reconcilePubSubRecord(rt, want, nil); err != nil {
		return err
	}
	// The GroupVersions follow the layouts; a configured one that was not
	// used goes.
	var err error
	have := rt.Configuration()
	for _, w := range want.Connections {
		cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, w.Name)
		for _, wg := range w.WriterGroups {
			gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, wg.Name)
			used, _ := rt.GroupVersion(gid)
			v := groupVersionOf(wg)
			if v == 0 || v < used || v == groupVersionOf(writerGroupNamed(connNamed(have, w.Name), wg.Name)) {
				continue
			}
			rerr := rt.RemoveWriterGroup(gid)
			_, aerr := rt.AddWriterGroup(cid, wg)
			err = errors.Join(err, rerr, aerr)
		}
	}
	return err
}

// reconcilePubSubRecord brings the runtime to configuration want with the
// fewest changes: a component whose own parameters differ is removed and added
// again with its children, one that is the same keeps running, and the
// children of it are compared in turn. A GroupVersion of 0 in want does not
// differ. The Enabled of the runtime follows want too. It reports to created
// every PubSubConnection, group, DataSetWriter, DataSetReader and
// PublishedDataSet it adds; without created
// want is an earlier configuration, and no GroupVersion differs.
func reconcilePubSubRecord(rt *pubsub.PubSub, want *ua.PubSubConfigurationDataType, created func(pubsub.ComponentID)) error {
	undo := created == nil
	if undo {
		created = func(pubsub.ComponentID) {}
	}
	have := rt.Configuration()
	for _, d := range have.PublishedDataSets {
		if w := pdsNamed(want, d.Name); w == nil || !sameEncoding(d, w) {
			if id, ok := rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, d.Name); ok {
				// This removes the writers of the data set too; they are
				// added again below.
				if err := rt.RemovePublishedDataSet(id); err != nil {
					return err
				}
			}
		}
	}
	have = rt.Configuration()
	for _, w := range want.PublishedDataSets {
		if pdsNamed(have, w.Name) == nil {
			id, err := rt.AddPublishedDataSet(w)
			if err != nil {
				return err
			}
			created(id)
		}
	}

	have = rt.Configuration()
	for _, c := range have.Connections {
		cid, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, c.Name)
		if !ok {
			continue
		}
		w := connNamed(want, c.Name)
		if w == nil || !sameEncoding(connOwn(c), connOwn(w)) {
			if err := rt.RemoveConnection(cid); err != nil {
				return err
			}
			continue
		}
		if err := removeChangedGroups(rt, cid, c, w, undo); err != nil {
			return err
		}
	}
	have = rt.Configuration()
	for _, w := range want.Connections {
		c := connNamed(have, w.Name)
		if c == nil {
			cid, err := rt.AddConnection(w)
			if err != nil {
				return err
			}
			// The groups came with the connection, which did not exist
			// before: no one else can have added them.
			created(cid)
			for _, g := range w.WriterGroups {
				if gid, ok := rt.Lookup(pubsub.KindWriterGroup, cid, g.Name); ok {
					createdWriterGroup(rt, gid, g, created)
				}
			}
			for _, g := range w.ReaderGroups {
				if gid, ok := rt.Lookup(pubsub.KindReaderGroup, cid, g.Name); ok {
					createdReaderGroup(rt, gid, g, created)
				}
			}
			continue
		}
		cid, _ := rt.Lookup(pubsub.KindConnection, pubsub.Root, c.Name)
		if err := addMissingGroups(rt, cid, c, w, created); err != nil {
			return err
		}
	}
	// The Enabled of PublishSubscribe itself (the Enable and Disable
	// Methods of its Status Object).
	if rt.Configuration().Enabled != want.Enabled {
		if want.Enabled {
			return rt.Enable(pubsub.Root)
		}
		return rt.Disable(pubsub.Root)
	}
	return nil
}

func removeChangedGroups(rt *pubsub.PubSub, cid pubsub.ComponentID, c, w *ua.PubSubConnectionDataType, undo bool) error {
	for _, g := range c.WriterGroups {
		gid, ok := rt.Lookup(pubsub.KindWriterGroup, cid, g.Name)
		if !ok {
			continue
		}
		wg := writerGroupNamed(w, g.Name)
		if wg == nil || !sameWriterGroup(g, wg, undo) {
			if err := rt.RemoveWriterGroup(gid); err != nil {
				return err
			}
			continue
		}
		for _, x := range g.DataSetWriters {
			if y := writerNamed(wg, x.Name); y == nil || !sameEncoding(x, y) {
				if id, ok := rt.Lookup(pubsub.KindDataSetWriter, gid, x.Name); ok {
					if err := rt.RemoveDataSetWriter(id); err != nil {
						return err
					}
				}
			}
		}
	}
	for _, g := range c.ReaderGroups {
		gid, ok := rt.Lookup(pubsub.KindReaderGroup, cid, g.Name)
		if !ok {
			continue
		}
		rg := readerGroupNamed(w, g.Name)
		if rg == nil || !sameEncoding(readerGroupOwn(g), readerGroupOwn(rg)) {
			if err := rt.RemoveReaderGroup(gid); err != nil {
				return err
			}
			continue
		}
		for _, x := range g.DataSetReaders {
			if y := readerNamed(rg, x.Name); y == nil || !sameEncoding(x, y) {
				if id, ok := rt.Lookup(pubsub.KindDataSetReader, gid, x.Name); ok {
					if err := rt.RemoveDataSetReader(id); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func addMissingGroups(rt *pubsub.PubSub, cid pubsub.ComponentID, c, w *ua.PubSubConnectionDataType, created func(pubsub.ComponentID)) error {
	for _, wg := range w.WriterGroups {
		g := writerGroupNamed(c, wg.Name)
		if g == nil {
			gid, err := rt.AddWriterGroup(cid, wg)
			if err != nil {
				return err
			}
			createdWriterGroup(rt, gid, wg, created)
			continue
		}
		gid, _ := rt.Lookup(pubsub.KindWriterGroup, cid, g.Name)
		for _, y := range wg.DataSetWriters {
			if writerNamed(g, y.Name) == nil {
				id, err := rt.AddDataSetWriter(gid, y)
				if err != nil {
					return err
				}
				created(id)
			}
		}
	}
	for _, rg := range w.ReaderGroups {
		g := readerGroupNamed(c, rg.Name)
		if g == nil {
			gid, err := rt.AddReaderGroup(cid, rg)
			if err != nil {
				return err
			}
			createdReaderGroup(rt, gid, rg, created)
			continue
		}
		gid, _ := rt.Lookup(pubsub.KindReaderGroup, cid, g.Name)
		for _, y := range rg.DataSetReaders {
			if readerNamed(g, y.Name) == nil {
				id, err := rt.AddDataSetReader(gid, y)
				if err != nil {
					return err
				}
				created(id)
			}
		}
	}
	return nil
}

// createdWriterGroup reports the WriterGroup gid that was added with g, and its
// DataSetWriters, which came with it.
func createdWriterGroup(rt *pubsub.PubSub, gid pubsub.ComponentID, g *ua.WriterGroupDataType, created func(pubsub.ComponentID)) {
	created(gid)
	for _, w := range g.DataSetWriters {
		if id, ok := rt.Lookup(pubsub.KindDataSetWriter, gid, w.Name); ok {
			created(id)
		}
	}
}

// createdReaderGroup is createdWriterGroup for a ReaderGroup.
func createdReaderGroup(rt *pubsub.PubSub, gid pubsub.ComponentID, g *ua.ReaderGroupDataType, created func(pubsub.ComponentID)) {
	created(gid)
	for _, r := range g.DataSetReaders {
		if id, ok := rt.Lookup(pubsub.KindDataSetReader, gid, r.Name); ok {
			created(id)
		}
	}
}

// connOwn, writerGroupOwn and readerGroupOwn are the parameters of a
// component without its children.
func connOwn(c *ua.PubSubConnectionDataType) *ua.PubSubConnectionDataType {
	x := *c
	x.WriterGroups, x.ReaderGroups = nil, nil
	return &x
}

func writerGroupOwn(g *ua.WriterGroupDataType) *ua.WriterGroupDataType {
	x := *g
	x.DataSetWriters = nil
	return &x
}

// sameWriterGroup reports whether a WriterGroup has the parameters want. Its
// GroupVersion is compared unless want has none, or undo is set.
func sameWriterGroup(have, want *ua.WriterGroupDataType, undo bool) bool {
	have, want = writerGroupOwn(have), writerGroupOwn(want)
	if undo || groupVersionOf(want) == 0 {
		have.MessageSettings, want.MessageSettings = withGroupVersion(have.MessageSettings, 0), withGroupVersion(want.MessageSettings, 0)
	}
	return sameEncoding(have, want)
}

// uadpGroupSettings returns the MessageSettings eo of a UADP WriterGroup, nil
// for others.
func uadpGroupSettings(eo *ua.ExtensionObject) *ua.UADPWriterGroupMessageDataType {
	if eo == nil {
		return nil
	}
	ms, _ := eo.Value.(*ua.UADPWriterGroupMessageDataType)
	return ms
}

// groupVersionOf returns the GroupVersion of a WriterGroup, 0 for none.
func groupVersionOf(g *ua.WriterGroupDataType) uint32 {
	if ms := uadpGroupSettings(g.MessageSettings); ms != nil {
		return ms.GroupVersion
	}
	return 0
}

// withGroupVersion returns the MessageSettings eo with the GroupVersion v.
func withGroupVersion(eo *ua.ExtensionObject, v uint32) *ua.ExtensionObject {
	ms := uadpGroupSettings(eo)
	if ms == nil {
		return eo
	}
	m, e := *ms, *eo
	m.GroupVersion, e.Value = v, &m
	return &e
}

func readerGroupOwn(g *ua.ReaderGroupDataType) *ua.ReaderGroupDataType {
	x := *g
	x.DataSetReaders = nil
	return &x
}

func named[T any](xs []*T, n string, nameOf func(*T) string) *T {
	if i := findByName(xs, n, nameOf); i >= 0 {
		return xs[i]
	}
	return nil
}

func pdsNamed(c *ua.PubSubConfigurationDataType, n string) *ua.PublishedDataSetDataType {
	return named(c.PublishedDataSets, n, func(x *ua.PublishedDataSetDataType) string { return x.Name })
}

func connNamed(c *ua.PubSubConfigurationDataType, n string) *ua.PubSubConnectionDataType {
	return named(c.Connections, n, func(x *ua.PubSubConnectionDataType) string { return x.Name })
}

func writerGroupNamed(c *ua.PubSubConnectionDataType, n string) *ua.WriterGroupDataType {
	return named(c.WriterGroups, n, func(x *ua.WriterGroupDataType) string { return x.Name })
}

func readerGroupNamed(c *ua.PubSubConnectionDataType, n string) *ua.ReaderGroupDataType {
	return named(c.ReaderGroups, n, func(x *ua.ReaderGroupDataType) string { return x.Name })
}

func writerNamed(g *ua.WriterGroupDataType, n string) *ua.DataSetWriterDataType {
	return named(g.DataSetWriters, n, func(x *ua.DataSetWriterDataType) string { return x.Name })
}

func readerNamed(g *ua.ReaderGroupDataType, n string) *ua.DataSetReaderDataType {
	return named(g.DataSetReaders, n, func(x *ua.DataSetReaderDataType) string { return x.Name })
}

// nodeOfPath returns the object of the element of a reference, or the null
// NodeId.
func (f *configFile) nodeOfPath(applied bool, p configPath) *ua.NodeID {
	null := ua.NewTwoByteNodeID(0)
	if !applied || len(p.names) == 0 {
		return null
	}
	rt := f.m.rt
	if p.sks != 0 {
		if h := f.m.s.ps.sks.Load(); h != nil {
			if n, ok := h.nodeOf(p.sks, p.names[0]); ok {
				return n
			}
		}
		return null
	}
	kinds := []pubsub.ComponentKind{pubsub.KindConnection}
	switch p.kind {
	case pubsub.KindPublishedDataSet:
		kinds = []pubsub.ComponentKind{pubsub.KindPublishedDataSet}
	case pubsub.KindWriterGroup, pubsub.KindReaderGroup:
		kinds = append(kinds, p.kind)
	case pubsub.KindDataSetWriter:
		kinds = append(kinds, pubsub.KindWriterGroup, p.kind)
	case pubsub.KindDataSetReader:
		kinds = append(kinds, pubsub.KindReaderGroup, p.kind)
	case pubsub.KindConnection, pubsub.KindPubSub:
	}
	if len(kinds) != len(p.names) {
		return null
	}
	cid := pubsub.Root
	for i, k := range kinds {
		var ok bool
		if cid, ok = rt.Lookup(k, cid, p.names[i]); !ok {
			return null
		}
	}
	if n, ok := f.m.s.PubSubNodeID(cid); ok {
		return n
	}
	return null
}
