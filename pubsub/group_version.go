// SPDX-License-Identifier: MIT

package pubsub

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/ua"
)

// The GroupVersion of a UADP WriterGroup "reflects the time of the last layout
// change of the content of the NetworkMessages published by the WriterGroup"
// (Part 14 §6.3.1.1.2). It is kept in one place, the MessageSettings of the
// group: what is sent, announced, shown and stored is that value.
//
// A version is used once something outside the runtime may know it: it was
// sent, announced or read while the runtime runs, or a change that gave it
// ended. A used version keeps its layout: another layout gets a greater version
// ("If the version is updated, the new value shall be greater than the previous
// value", Part 4 §7.43), also the one that comes back after a change that was
// used is undone. A version that was not used is forgotten with its layout, so
// that the layout before it has its version again.

// LastGroupVersion is the greatest GroupVersion a change of the layout of a
// WriterGroup gets. The UInt32 VersionTimes above it are kept for the changes
// that bring an earlier configuration back ([PubSub.BeginUndo]): these get a
// greater version too, and must not fail for want of one. A WriterGroup whose
// GroupVersion was not used may be configured with one of them.
const LastGroupVersion = math.MaxUint32 - 256

// ErrGroupVersionExhausted reports a change of the layout of a WriterGroup that
// has no greater GroupVersion (Part 4 §7.43): it is [LastGroupVersion] or above,
// or that of a change that brings an earlier configuration back is the last one
// of the UInt32 VersionTime. It comes with ua.StatusBadConfigurationError, and
// the change is not made.
var ErrGroupVersionExhausted = errors.New("pubsub: no GroupVersion is left")

// ErrGroupVersionLower reports a change that gives a WriterGroup a GroupVersion
// below the one it has (Part 4 §7.43: "If the version is updated, the new value
// shall be greater than the previous value"). It comes with
// ua.StatusBadConfigurationError.
var ErrGroupVersionLower = errors.New("pubsub: the GroupVersion is lower than that of the WriterGroup")

// maxUsedVersions bounds the used versions of a group that are kept. The
// lowest make room; a configured version below is then not used again.
const maxUsedVersions = 256

// groupLayout identifies the layout of the NetworkMessages of a group.
type groupLayout [sha256.Size]byte

// layoutWriter is what a DataSetWriter contributes to the layout.
type layoutWriter struct {
	id, offset uint16
	fields     ua.DataSetFieldContentMask
	message    ua.UADPDataSetMessageContentMask
	md         *ua.DataSetMetaDataType
}

// layoutOf returns the layout of a group with the NetworkMessageContentMask
// mask and writers: the parameters Part 14 §6.3.1.1.2 lists, and of the
// DataSets, beside the MinorVersion, the MajorVersion and the types of the
// fields, of which a change "shall result in an update of the majorVersion"
// (§6.2.3.2.6).
func layoutOf(mask ua.UADPNetworkMessageContentMask, writers []layoutWriter) groupLayout {
	slices.SortFunc(writers, func(a, b layoutWriter) int { return int(a.id) - int(b.id) })
	le := binary.LittleEndian
	b := le.AppendUint32(nil, uint32(mask))
	for _, w := range writers {
		b = le.AppendUint16(b, w.id)
		b = le.AppendUint16(b, w.offset)
		b = le.AppendUint32(b, uint32(w.fields))
		b = le.AppendUint32(b, uint32(w.message))
		if w.md == nil {
			b = append(b, 0)
			continue
		}
		b = append(b, 1)
		var v ua.ConfigurationVersionDataType
		if w.md.ConfigurationVersion != nil {
			v = *w.md.ConfigurationVersion
		}
		b = le.AppendUint32(b, v.MajorVersion)
		b = le.AppendUint32(b, v.MinorVersion)
		b = le.AppendUint32(b, uint32(len(w.md.Fields)))
		for _, f := range w.md.Fields {
			if f == nil {
				f = &ua.FieldMetaData{}
			}
			var dt string
			if f.DataType != nil {
				dt = f.DataType.String()
			}
			b = append(b, f.BuiltInType)
			b = le.AppendUint32(b, uint32(len(dt)))
			b = append(b, dt...)
			b = le.AppendUint32(b, uint32(f.ValueRank))
			b = le.AppendUint32(b, uint32(len(f.ArrayDimensions)))
			for _, d := range f.ArrayDimensions {
				b = le.AppendUint32(b, d)
			}
			b = le.AppendUint32(b, f.MaxStringLength)
		}
	}
	return sha256.Sum256(b)
}

// groupVersions are the used versions of a WriterGroup. They are guarded by
// PubSub.mu and outlive the component (versionRecords).
type groupVersions struct {
	// last and layout are the version used last and its layout, 0 for none;
	// highest is the greatest one.
	last    uint32
	layout  groupLayout
	highest uint32
	// used are the layouts of the used versions, those of this run and all of
	// them unless cut.
	used map[uint32]groupLayout
	cut  bool
	// updating: the group existed when the change that is in progress began.
	updating bool
}

// use notes that the version v is used for the layout l.
func (r *groupVersions) use(v uint32, l groupLayout) {
	if r.used == nil {
		r.used = map[uint32]groupLayout{}
	}
	r.last, r.layout, r.highest = v, l, max(r.highest, v)
	r.used[v] = l
	if len(r.used) > maxUsedVersions {
		lowest := v
		for x := range r.used {
			lowest = min(lowest, x)
		}
		delete(r.used, lowest)
		r.cut = true
	}
}

// free reports whether v may be the version of the layout l.
func (r *groupVersions) free(v uint32, l groupLayout) bool {
	if v > r.highest {
		return true
	}
	if x, ok := r.used[v]; ok {
		return x == l
	}
	return !r.cut
}

// next returns the version of the layout l at the VersionTime now: the
// configured one, 0 for none, unless it is used for another layout; else the
// last used one if the layout is its layout, or a greater one, also than floor
// for a group without used versions. Only an undo passes limit, up to the last
// VersionTime.
func (r *groupVersions) next(now uint32, l groupLayout, configured, floor, limit uint32) (uint32, error) {
	switch {
	case configured != 0 && r.free(configured, l):
		if configured > limit && configured > r.highest && r.highest != 0 {
			return 0, ErrGroupVersionExhausted
		}
		return configured, nil
	case r.last != 0 && r.layout == l:
		return r.last, nil
	case r.highest >= limit:
		return 0, ErrGroupVersionExhausted
	case r.highest != 0:
		floor = r.highest
	}
	return max(min(now, limit), floor+1), nil
}

// versionLimit is the greatest GroupVersion a change in progress may give. p.mu is held.
func (p *PubSub) versionLimit() uint32 {
	if p.undos > 0 {
		return math.MaxUint32
	}
	return LastGroupVersion
}

// versionKey finds the used versions of a WriterGroup: by what its subscribers
// know it by, or by its names.
type versionKey struct {
	wire        sequenceKey
	conn, group string
}

type versionRecord struct {
	n        uint64 // when it was kept
	versions *groupVersions
}

// versionRecords are the used versions of the groups that were removed, for
// those that are added again: a change of a configuration removes and adds
// components. The records are guarded by PubSub.mu.
type versionRecords struct {
	n       uint64
	records map[versionKey]versionRecord
	// floor is the greatest version of the groups that are not known any more.
	floor uint32
}

// raise makes v part of the floor. Those kept for undoing are not: a group
// they were configured for would leave none for the other groups.
func (s *versionRecords) raise(v uint32) {
	if v < LastGroupVersion {
		s.floor = max(s.floor, v)
	}
}

func (g *writerGroup) versionKeys() []versionKey {
	k := g.sequenceKey()
	k.securityGroup = ""
	return []versionKey{{wire: k}, {conn: g.conn.name, group: g.name}}
}

// keep keeps the used versions r of a group under its keys.
func (s *versionRecords) keep(keys []versionKey, r *groupVersions) {
	if r.last == 0 {
		return
	}
	if s.records == nil {
		s.records = map[versionKey]versionRecord{}
	}
	for _, k := range keys {
		s.records[k] = versionRecord{n: s.n, versions: r}
		s.n++
		if len(s.records) > maxSequenceRecords {
			oldest, n := k, s.n
			for x, v := range s.records {
				if v.n < n {
					oldest, n = x, v.n
				}
			}
			s.raise(s.records[oldest].versions.highest)
			delete(s.records, oldest)
		}
	}
}

// take returns the used versions of the first of keys that has some and forgets
// them, none if no key has.
func (s *versionRecords) take(keys []versionKey) *groupVersions {
	for _, k := range keys {
		r, ok := s.records[k]
		if !ok {
			continue
		}
		for x, v := range s.records {
			if v.versions == r.versions {
				delete(s.records, x)
			}
		}
		return r.versions
	}
	return &groupVersions{}
}

// version is the GroupVersion of a group, 0 if it has none (JSON).
func (g *writerGroup) version() uint32 {
	if g.uadpMsg == nil {
		return 0
	}
	return g.uadpMsg.GroupVersion
}

// use notes that the GroupVersion of the group is used. p.mu is held.
func (g *writerGroup) use() {
	if g.uadpMsg == nil || g.versionUsed {
		return
	}
	g.versionUsed, g.configured = true, 0
	g.versions.use(g.uadpMsg.GroupVersion, g.layout)
}

// layoutWith is the layout of the group with writers.
func (g *writerGroup) layoutWith(writers []*dataSetWriter) groupLayout {
	ws := make([]layoutWriter, 0, len(writers))
	for _, w := range writers {
		x := layoutWriter{id: w.cfg.DataSetWriterID, offset: w.dsOffset, fields: w.cfg.DataSetFieldContentMask, message: w.uadpMask}
		if w.pds != nil {
			x.md = w.pds.md
		}
		ws = append(ws, x)
	}
	return layoutOf(g.uadpMsg.NetworkMessageContentMask, ws)
}

// layoutChange is a change of the layout of a group to the layout l, with the
// version v.
type layoutChange struct {
	g *writerGroup
	l groupLayout
	v uint32
}

// planLayout plans the change of the DataSetWriters of a group to writers. It
// fails if there is no version for it. p.mu is held.
func (p *PubSub) planLayout(g *writerGroup, writers []*dataSetWriter) (layoutChange, error) {
	if g.uadpMsg == nil || g.building {
		return layoutChange{g: g}, nil
	}
	l := g.layoutWith(writers)
	v, err := g.versions.next(versionTime(time.Now()), l, g.configured, p.versions.floor, p.versionLimit())
	if err != nil {
		return layoutChange{}, versionErr(g, err)
	}
	return layoutChange{g: g, l: l, v: v}, nil
}

func versionErr(g *writerGroup, err error) error {
	return fmt.Errorf("pubsub: connection %q: writer group %q: %w: %w", g.conn.name, g.name, err, ua.StatusBadConfigurationError)
}

// setLayout applies a planned change when the group has its DataSetWriters. A
// change in progress reports the version when it ends. p.mu is held.
func (p *PubSub) setLayout(c layoutChange) {
	g := c.g
	g.held = g.held || p.changes > 0
	if c.v == 0 {
		return
	}
	old := g.uadpMsg.GroupVersion
	g.layout, g.uadpMsg.GroupVersion = c.l, c.v
	g.versionUsed = g.versions.isLast(c.v, c.l)
	switch {
	case c.v == old:
	case g.held:
		if !g.versionChanged {
			g.versionChanged, g.oldVersion = true, old
		}
	default:
		p.emit(Event{Type: EventGroupVersionChanged, Component: g.info()})
	}
}

// startVersion gives a new group, which has its writers, its version. p.mu is
// held.
func (p *PubSub) startVersion(g *writerGroup) error {
	g.building = false
	g.held = p.changes > 0
	if g.uadpMsg == nil {
		return nil
	}
	r := g.versions
	g.configured = g.uadpMsg.GroupVersion
	if r.updating && g.configured != 0 && g.configured < r.last {
		if p.undos == 0 {
			return versionErr(g, ErrGroupVersionLower)
		}
		// What is undone was used: the version is greater than it.
		g.configured = 0
	}
	g.uadpMsg.GroupVersion = 0
	c, err := p.planLayout(g, g.writers)
	if err != nil {
		return err
	}
	g.layout, g.uadpMsg.GroupVersion = c.l, c.v
	g.versionUsed = r.isLast(c.v, c.l)
	return nil
}

// Change is a change of the configuration that is in progress. While there is
// one, the WriterGroups it adds and those whose DataSetWriters it changes do
// not publish, are not announced and execute no Action requests, and what it
// changes does not use their GroupVersions: a change that is undone before it ends
// leaves them as they were. The DataSetReaders it adds, also in place of those it
// changes, stay PreOperational and do not subscribe: one that is undone delivers
// nothing to their targets. The other components go on.
//
// A Change is for one that changes its configuration in several steps, or that
// may have to undo it, as the server does that stores it first.
type Change struct {
	p     *PubSub
	undo  bool
	ended bool
}

// BeginChange begins a change of the configuration, which is made with the
// other methods of the runtime. A change that gives a WriterGroup it removed
// and adds again a lower GroupVersion than it had is refused
// ([ErrGroupVersionLower]).
func (p *PubSub) BeginChange() *Change { return p.beginChange(false) }

// BeginUndo is [PubSub.BeginChange] of a change that brings back an earlier
// configuration: a lower GroupVersion that this gives a WriterGroup is replaced
// by the one the group has, if its layout stays, or by a greater one, which may
// be above [LastGroupVersion].
func (p *PubSub) BeginUndo() *Change { return p.beginChange(true) }

func (p *PubSub) beginChange(undo bool) *Change {
	p.lock()
	defer p.unlock()
	if p.changes == 0 {
		for _, g := range p.writerGroups() {
			if p.running && !g.held {
				g.use()
			}
			g.versions.updating = true
			p.updating = append(p.updating, g.versions)
		}
		if p.released == nil {
			p.released = make(chan struct{})
			p.standing = p.configuration()
		}
	}
	p.changes++
	if undo {
		p.undos++
	}
	return &Change{p: p, undo: undo}
}

// End ends the change. With publish the WriterGroups it held back publish, with
// the GroupVersion they have now, and the DataSetReaders it held back subscribe.
// Without, they stay held back until a later change ends with publish: the caller does not know yet whether the
// configuration is the one that stands. End does nothing the second time.
func (c *Change) End(publish bool) {
	p := c.p
	p.lock()
	defer p.unlock()
	if c.ended {
		return
	}
	c.ended = true
	p.changes--
	if c.undo {
		p.undos--
	}
	if p.changes > 0 {
		return
	}
	for _, r := range p.updating {
		r.updating = false
	}
	p.updating = nil
	if !publish {
		return
	}
	for _, g := range p.writerGroups() {
		g.held = false
		if p.running {
			g.use()
		}
		changed := g.versionChanged && g.version() != g.oldVersion
		g.versionChanged = false
		if changed {
			p.emit(Event{Type: EventGroupVersionChanged, Component: g.info()})
		}
	}
	for _, r := range p.readers() {
		r.held = false
	}
	if p.running {
		p.reconcileLocked()
	}
	close(p.released)
	p.released, p.standing = nil, nil
}

// Holds reports whether WriterGroups or DataSetReaders are held back, by this
// change or one before it that ended without publishing.
func (c *Change) Holds() bool {
	p := c.p
	p.lock()
	defer p.unlock()
	return slices.ContainsFunc(p.writerGroups(), func(g *writerGroup) bool { return g.held }) ||
		slices.ContainsFunc(p.readers(), func(r *dataSetReader) bool { return r.held })
}

func (p *PubSub) readers() []*dataSetReader {
	var out []*dataSetReader
	for _, c := range p.conns {
		for _, g := range c.rgs {
			out = append(out, g.readers...)
		}
	}
	return out
}

func (p *PubSub) writerGroups() []*writerGroup {
	var out []*writerGroup
	for _, c := range p.conns {
		out = append(out, c.wgs...)
	}
	return out
}

// useVersions notes that the GroupVersions of the groups of cs are used, as what
// is read of a configuration that does not change now. p.mu is held.
func (p *PubSub) useVersions(gs ...*writerGroup) {
	if !p.running || p.changes > 0 {
		return
	}
	for _, g := range gs {
		if !g.held {
			g.use()
		}
	}
}

// GroupVersion returns the GroupVersion of a WriterGroup, 0 if it has none: that
// before a change that is in progress.
func (p *PubSub) GroupVersion(id ComponentID) (uint32, error) {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[id].(*writerGroup)
	if !ok {
		return 0, notFound(KindWriterGroup, id)
	}
	if p.changes > 0 || g.held {
		return g.versions.last, nil
	}
	p.useVersions(g)
	return g.version(), nil
}

// GroupLayout returns the GroupVersion of a WriterGroup and what identifies the
// layout it is of, for a store that keeps both ([WithGroupLayout]); 0 and nil
// for a group without one. Unlike [PubSub.GroupVersion] it is that of a change
// that is in progress.
func (p *PubSub) GroupLayout(id ComponentID) (version uint32, layout []byte, err error) {
	p.lock()
	defer p.unlock()
	g, ok := p.comps[id].(*writerGroup)
	if !ok {
		return 0, nil, notFound(KindWriterGroup, id)
	}
	if g.uadpMsg == nil {
		return 0, nil, nil
	}
	return g.version(), bytes.Clone(g.layout[:]), nil
}

// groupLayoutKey is the key of the layout in the GroupProperties of a stored
// WriterGroup: in namespace 0, whose index a store does not map to another.
var groupLayoutKey = ua.QualifiedName{Name: "go-opcua.GroupVersionLayout"}

func isGroupLayout(kv *ua.KeyValuePair) bool {
	return kv != nil && kv.Key != nil && *kv.Key == groupLayoutKey
}

// WithGroupLayout returns a copy of the configuration g of a WriterGroup for a
// store, whose GroupVersion is that of layout ([PubSub.GroupLayout]): in the
// GroupProperties, under a key of its own. A layout is needed where g does not
// tell it, as it is stored without some of its DataSetWriters. Without layout (nil) the
// copy has none, as the configuration of a runtime.
func WithGroupLayout(g *ua.WriterGroupDataType, layout []byte) *ua.WriterGroupDataType {
	out := *g
	if out.GroupProperties = slices.DeleteFunc(slices.Clone(g.GroupProperties), isGroupLayout); len(out.GroupProperties) == 0 {
		out.GroupProperties = nil
	}
	if layout != nil {
		key := groupLayoutKey
		out.GroupProperties = append(out.GroupProperties, &ua.KeyValuePair{Key: &key, Value: ua.MustVariant(layout)})
	}
	return &out
}

// StoredGroupLayout returns the layout [WithGroupLayout] gave g, nil for none;
// an empty one is that of no group.
func StoredGroupLayout(g *ua.WriterGroupDataType) []byte {
	i := slices.IndexFunc(g.GroupProperties, isGroupLayout)
	if i < 0 {
		return nil
	}
	var layout []byte
	if v := g.GroupProperties[i].Value; v != nil {
		layout, _ = v.Value().([]byte)
	}
	return append([]byte{}, layout...)
}

// RestoreGroupVersions tells the runtime that the GroupVersions of cfg, a valid
// configuration an earlier run of it stored, were used: for the layout a group
// was stored with ([WithGroupLayout]), or for the one it has in cfg. The
// WriterGroups of cfg that are added then keep theirs, in whatever steps they
// get their DataSetWriters; one with another layout in the end gets a greater
// GroupVersion.
func (p *PubSub) RestoreGroupVersions(cfg *ua.PubSubConfigurationDataType) {
	mds := map[string]*ua.DataSetMetaDataType{}
	for _, d := range cfg.PublishedDataSets {
		mds[d.Name] = d.DataSetMetaData
	}
	p.lock()
	defer p.unlock()
	for _, c := range cfg.Connections {
		conn := &connection{base: base{name: c.Name}}
		conn.pubID, _ = p.publisherOf(c)
		conn.url, _, _ = connectionURL(c)
		for _, x := range c.WriterGroups {
			ms, ok := eoValue(x.MessageSettings).(*ua.UADPWriterGroupMessageDataType)
			if !ok || ms.GroupVersion == 0 {
				continue
			}
			var l groupLayout // of no group, as one that cannot be read
			if stored := StoredGroupLayout(x); stored != nil {
				copy(l[:], stored)
			} else {
				l = storedLayout(ms, x.DataSetWriters, mds)
			}
			if g := p.liveGroup(conn.name, x.Name); g != nil {
				g.versions.restore(ms.GroupVersion, l)
				g.versionUsed = g.versions.isLast(g.version(), g.layout)
				continue
			}
			keys := (&writerGroup{base: base{name: x.Name}, conn: conn, cfg: x}).versionKeys()
			r := p.versions.take(keys)
			r.restore(ms.GroupVersion, l)
			p.versions.keep(keys, r)
		}
	}
}

// CheckGroupVersions reports whether the WriterGroups of the runtime can have the
// GroupVersions of cfg, a valid configuration: the error is the one a change to
// cfg would have ([ErrGroupVersionExhausted]). It changes nothing, so that a
// change that cannot be made is not begun.
func (p *PubSub) CheckGroupVersions(cfg *ua.PubSubConfigurationDataType) error {
	mds := map[string]*ua.DataSetMetaDataType{}
	for _, d := range cfg.PublishedDataSets {
		mds[d.Name] = d.DataSetMetaData
	}
	p.lock()
	defer p.unlock()
	for _, c := range cfg.Connections {
		for _, x := range c.WriterGroups {
			ms, ok := eoValue(x.MessageSettings).(*ua.UADPWriterGroupMessageDataType)
			g := p.liveGroup(c.Name, x.Name)
			if !ok || g == nil {
				continue
			}
			if _, err := g.versions.next(0, storedLayout(ms, x.DataSetWriters, mds), ms.GroupVersion, 0, p.versionLimit()); err != nil {
				return versionErr(g, err)
			}
		}
	}
	return nil
}

// GroupVersionMark returns a GroupVersion no WriterGroup of the runtime had a
// greater one than, those that were removed included, for a store that does not
// keep the removed ones. Those above [LastGroupVersion] do not count.
func (p *PubSub) GroupVersionMark() uint32 {
	p.lock()
	defer p.unlock()
	s := versionRecords{floor: p.versions.floor}
	for _, r := range p.versions.records {
		s.raise(r.versions.highest)
	}
	for _, g := range p.writerGroups() {
		s.raise(g.versions.highest)
		s.raise(g.version())
	}
	return s.floor
}

// RestoreGroupVersionMark tells the runtime the GroupVersionMark of an earlier
// run. A WriterGroup the runtime does not know gets a greater GroupVersion,
// unless it is configured with one: it may have been removed in that run, and
// subscribers may know its versions (Part 4 §7.43: "the new value shall be
// greater than the previous value").
func (p *PubSub) RestoreGroupVersionMark(v uint32) {
	p.lock()
	defer p.unlock()
	p.versions.raise(v)
}

// storedLayout is the layout of a group with the settings ms and writers, whose
// DataSets have the DataSetMetaData mds.
func storedLayout(ms *ua.UADPWriterGroupMessageDataType, writers []*ua.DataSetWriterDataType, mds map[string]*ua.DataSetMetaDataType) groupLayout {
	ws := make([]layoutWriter, 0, len(writers))
	for _, w := range writers {
		lw := layoutWriter{id: w.DataSetWriterID, fields: w.DataSetFieldContentMask, message: DefaultUADPDataSetMessageContentMask, md: mds[w.DataSetName]}
		if m, ok := eoValue(w.MessageSettings).(*ua.UADPDataSetWriterMessageDataType); ok {
			lw.offset, lw.message = m.DataSetOffset, m.DataSetMessageContentMask
		}
		ws = append(ws, lw)
	}
	return layoutOf(ms.NetworkMessageContentMask, ws)
}

// restore notes that the version v was used for the layout l in an earlier run.
// The greatest one is the last: a lower one has been replaced since. What the
// earlier run used below it is not known.
func (r *groupVersions) restore(v uint32, l groupLayout) {
	r.cut = true
	if v > r.last {
		r.use(v, l)
	}
}

// isLast reports whether v, of the layout l, is the last version used.
func (r *groupVersions) isLast(v uint32, l groupLayout) bool { return v == r.last && l == r.layout }

// liveGroup returns the group of that name, nil if there is none. p.mu is held.
func (p *PubSub) liveGroup(conn, group string) *writerGroup {
	for _, g := range p.writerGroups() {
		if g.conn.name == conn && g.name == group {
			return g
		}
	}
	return nil
}

// waitReleased waits while a change holds a group back. It reports whether it
// waited, and false for ok if ctx ended or the group is not the one of gen.
func (p *PubSub) waitReleased(ctx context.Context, g *writerGroup, gen uint64) (waited, ok bool) {
	for {
		p.lock()
		held, released, same := g.held, p.released, g.gen == gen
		p.unlock()
		if !same || !held {
			return waited, same
		}
		waited = true
		select {
		case <-ctx.Done():
			return true, false
		case <-released:
		}
	}
}
