// SPDX-License-Identifier: MIT

package fxserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// persistence keeps the persistent ConnectionEndpoints of the server in a
// store (design docs/design/uafx-persistent-connections.md §4). The domain
// holds what is committed; the mirror (eps, comps) is it decoded, with the
// NodeIds in the server's namespace indexes.
//
// Lock order: Connections.call, then the PubSub transaction of the server,
// then gate, then mu, then Connections.mu and the locks of the controls.
// Nothing holding gate or mu changes the PubSub configuration: its hook
// takes them. mu is never held while the store runs (outside): the readers
// (Persistence, HeldPubSubIDs, reserved, ...) do not wait for it.
type persistence struct {
	c       *Connections
	d       *fxstore.Domain
	strict  bool
	timeout time.Duration

	// gate orders the writes of the store (lock, lockOwed): a write reads
	// the records, writes the store with mu released, then reads them
	// again, and no other write runs in between.
	gate  chan struct{}
	mu    sync.Mutex
	eps   map[string]*epRecord   // by key ("ep/...")
	comps map[string]*compRecord // by key ("pc/...")
	quar  map[string]*quarantined
	// nodes are NodeIds the records reserve: all of them until the
	// restore is done, those of the quarantined records afterwards.
	nodes map[string]bool
	// restored are the endpoints the start restored.
	restored []*ua.NodeID
	// vars are the stored configuration Variables (storedvars.go), by
	// key ("sv/..."); notApplied are those the start did not apply.
	vars       map[string]*storedVar
	notApplied map[string]StoredVariable

	// own: the PubSub transaction running is one of this package's own
	// (Connections.change), set and cleared in it.
	own bool
	// retrying is the identity of the record RetryRestore restores.
	retrying *epIdentity

	// batchFault, set by a test, is the error of every batch.
	batchFault error

	// diverged counts the required writes the store refused for good.
	diverged int

	// backoff and next pace the settling of a fenced domain (monitor).
	backoff time.Duration
	next    time.Time
	// settling: settle writes the store, and what p holds does not follow it
	// yet. beforeReload, set by a test, runs between the two.
	settling     bool
	beforeReload func()
}

// epRecord is a decoded endpoint record.
type epRecord struct {
	key  string // "ep/<ac>/<endpoint>"
	id   *epIdentity
	body *epBody
}

// ownCallKey marks the context of the PubSub changes an EstablishConnections
// call makes itself: their records are written at its commit point.
type ownCallKey struct{}

func ownCall(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(ownCallKey{}).(bool)
	return v
}

// defaultStoreTimeout bounds one store operation.
const defaultStoreTimeout = 10 * time.Second

func (p *persistence) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), p.timeout)
}

// lock takes the gate of the writes of the store, then mu. It is false,
// with nothing taken, when another write held the gate for StoreTimeout:
// the write is not made.
func (p *persistence) lock() bool {
	if !p.takeGate() {
		return false
	}
	p.mu.Lock()
	return true
}

// lockOwed takes mu, after the gate if it is free within StoreTimeout;
// held tells whether it is. Without the gate the caller writes nothing
// but what the store owes (requireLocked): Domain.Require keeps it until
// it is written.
func (p *persistence) lockOwed() (held bool) {
	held = p.takeGate()
	p.mu.Lock()
	return held
}

// tryLock takes the gate and mu if the gate is free.
func (p *persistence) tryLock() bool {
	select {
	case p.gate <- struct{}{}:
		p.mu.Lock()
		return true
	default:
		return false
	}
}

func (p *persistence) takeGate() bool {
	select {
	case p.gate <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(p.timeout)
	defer t.Stop()
	select {
	case p.gate <- struct{}{}:
		return true
	case <-t.C:
		p.c.log.Warn("uafx: a write of the persistent ConnectionEndpoints store waited StoreTimeout for another one")
		return false
	}
}

// unlock releases what lock took.
func (p *persistence) unlock() {
	p.mu.Unlock()
	<-p.gate
}

// unlockOwed releases what lockOwed took.
func (p *persistence) unlockOwed(held bool) {
	p.mu.Unlock()
	if held {
		<-p.gate
	}
}

// outside runs f, a write of the Domain, with mu released and taken again
// after it, also when the Store ends the goroutine: the readers do not wait
// for the store (design §9.4). The gate stays held.
func (p *persistence) outside(f func()) {
	p.mu.Unlock()
	defer p.mu.Lock()
	f()
}

// apply is Domain.Apply outside mu.
func (p *persistence) apply(ctx context.Context, b fxstore.Batch) (o fxstore.Outcome, err error) {
	p.outside(func() { o, err = p.d.Apply(ctx, b) })
	return o, err
}

// namespaces returns the NamespaceArray of the server.
func (c *Connections) namespaces() []string { return namespaceArray(c.srv) }

// keyOf returns the record key of the endpoint e of the AutomationComponent
// ac.
func (c *Connections) keyOf(ac *automationComponent, e *endpoint) string {
	return "ep/" + endpointKey(ac.id, e.id, c.namespaces())
}

// reload rebuilds the mirror from the committed state of the domain. The
// caller holds p.mu. Every record ends up accounted for (design §4.6,
// §4.7): in the mirror, or quarantined. A record with a NodeId in a
// namespace the server does not have is quarantined, retryable, with its
// reservations by namespace URI; so is an endpoint record whose component
// record has one. A record of a durable removal (RemovePending) needs no
// NodeId to be completed: it is in the mirror as written.
func (p *persistence) reload() {
	cur := p.c.namespaces()
	p.eps, p.comps, p.vars = map[string]*epRecord{}, map[string]*compRecord{}, map[string]*storedVar{}
	unmapped := map[string]string{} // endpoint key -> reason
	st := p.d.State()
	p.reconcileQuarLocked(st)
	for _, k := range sortedKeys(st) {
		v := st[k]
		if p.quar[k] != nil {
			continue
		}
		switch {
		case strings.HasPrefix(k, "ep/"):
			id, body, err := decodeEndpoint(v)
			if err != nil {
				continue // quarantined by openPersistence
			}
			r := newRemapper(id.Namespaces, cur)
			if !r.identity() && (r.remap(id) != nil || r.remap(body) != nil) {
				if body.State != stateActive {
					// As written: the remap may have changed some.
					id, body, _ = decodeEndpoint(v)
					p.eps[k] = &epRecord{key: k, id: id, body: body}
					continue
				}
				unmapped[k] = "a namespace of the record is not in the server: " + strings.Join(missingOf(v, cur), ", ")
				continue
			}
			id.Namespaces = cur
			p.eps[k] = &epRecord{key: k, id: id, body: body}
		case strings.HasPrefix(k, "sv/"):
			p.loadStoredLocked(k, v, cur)
		case strings.HasPrefix(k, "pc/"):
			cr, err := decodeComponent(v)
			if err != nil {
				continue // quarantined by openPersistence
			}
			r := newRemapper(cr.Namespaces, cur)
			if !r.identity() && r.remap(cr) != nil {
				fresh, _ := decodeComponent(v)
				reason := "a namespace of the component record " + k + " is not in the server: " + strings.Join(usedMissing(fresh.Namespaces, cur, fresh), ", ")
				for _, ref := range cr.Refs {
					if _, ok := unmapped[ref]; !ok {
						unmapped[ref] = reason
					}
				}
				continue
			}
			cr.Namespaces = cur
			p.comps[k] = cr
		}
	}
	for k, reason := range unmapped {
		if er := p.eps[k]; er != nil && er.body.State != stateActive {
			continue // a removal: completed without its components
		}
		delete(p.eps, k)
		v := st[k]
		idn, _, err := decodeEndpoint(v)
		if err != nil {
			continue
		}
		q := (&quarantined{key: k, value: v, reason: reason, retryable: true}).withIdentity(idn, cur)
		p.quar[k] = q
		for _, n := range q.nodes {
			p.nodes[n] = true
		}
	}
}

// reconcileQuarLocked makes the quarantine follow the committed state st:
// a write with an unknown outcome that moved a record to q/ (quarantine),
// back from it (RetryRestore) or deleted it (Discard) may have committed
// after all, which a settled domain shows. A quarantined record is where
// st has it, under q/ or ep/; one st no longer has was discarded, and what
// it reserved is released. The caller holds p.mu.
func (p *persistence) reconcileQuarLocked(st map[string][]byte) {
	for _, k := range sortedKeys(p.quar) {
		q := p.quar[k]
		if _, ok := st[k]; ok {
			continue
		}
		where := ""
		if q.endpoint() {
			suffix := strings.TrimPrefix(strings.TrimPrefix(k, "q/"), "ep/")
			for _, alt := range []string{"q/" + suffix, "ep/" + suffix} {
				if _, ok := st[alt]; ok {
					where = alt
					break
				}
			}
		}
		delete(p.quar, k)
		if where == "" {
			for _, n := range q.nodes {
				delete(p.nodes, n)
			}
			continue
		}
		q.key = where
		p.quar[where] = q
	}
}

// missingOf returns the namespaces the endpoint record v uses that cur
// does not have.
func missingOf(v []byte, cur []string) []string {
	id, body, err := decodeEndpoint(v)
	if err != nil {
		return nil
	}
	return usedMissing(id.Namespaces, cur, id, body)
}

// --- staged batches ---------------------------------------------------------

// staged is a batch being built on a copy of the mirror: the endpoint
// records it writes and the component records whose references follow.
type staged struct {
	p     *persistence
	ns    []string
	eps   map[string]*epRecord
	comps map[string]*compRecord
	put   map[string]bool
	del   map[string]bool
	// undo: what is staged is of a change that undoes another one, or stands.
	undo bool
}

func (p *persistence) begin() *staged {
	s := &staged{p: p, ns: p.c.namespaces(), eps: maps.Clone(p.eps), comps: map[string]*compRecord{},
		put: map[string]bool{}, del: map[string]bool{}}
	for k, cr := range p.comps {
		cp := *cr
		cp.Refs = slices.Clone(cr.Refs)
		s.comps[k] = &cp
	}
	return s
}

// putEndpoint stages the record r of an endpoint that references the
// components comps (in their dependency order).
func (s *staged) putEndpoint(r *epRecord, comps []*compRecord) {
	keys, paths := compKeys(comps)
	for i, cr := range comps {
		k := keys[i]
		cur := s.comps[k]
		if cur == nil {
			cp := *cr
			cp.Refs = []string{r.key}
			s.comps[k] = &cp
			s.put[k], s.del[k] = true, false
			continue
		}
		before, _ := encodeComponent(cur)
		cur.Config, cur.Removed = newerConfig(cur.Config, cr.Config), false
		if !slices.Contains(cur.Refs, r.key) {
			cur.Refs = append(cur.Refs, r.key)
		}
		if after, _ := encodeComponent(cur); !bytes.Equal(before, after) {
			s.put[k] = true
		}
	}
	if old := s.eps[r.key]; old != nil {
		for _, k := range old.id.Components {
			if !slices.Contains(keys, k) {
				s.unref(k, r.key)
			}
		}
	}
	r.id.Components, r.id.Paths = keys, paths
	s.eps[r.key] = r
	s.put[r.key], s.del[r.key] = true, false
}

// compKeys returns the record keys and the paths of comps.
func compKeys(comps []*compRecord) (keys, paths []string) {
	keys = make([]string, 0, len(comps))
	paths = make([]string, 0, len(comps))
	for _, cr := range comps {
		path := componentPath(pubsub.ComponentKind(cr.Kind), cr.Path...)
		keys, paths = append(keys, "pc/"+componentKey(path)), append(paths, path)
	}
	return keys, paths
}

// dropEndpoint stages the removal of the record key and of its references.
func (s *staged) dropEndpoint(key string) {
	old := s.eps[key]
	if old == nil {
		return
	}
	for _, k := range old.id.Components {
		s.unref(k, key)
	}
	delete(s.eps, key)
	s.put[key], s.del[key] = false, true
}

// unref drops the reference of the endpoint record ep to the component
// record k, which goes when it has none left (design §4.2: its durable
// references).
func (s *staged) unref(k, ep string) {
	cr := s.comps[k]
	if cr == nil {
		return
	}
	cr.Refs = slices.DeleteFunc(cr.Refs, func(x string) bool { return x == ep })
	if len(cr.Refs) == 0 {
		delete(s.comps, k)
		s.put[k], s.del[k] = false, true
		return
	}
	s.put[k] = true
}

// active reports whether a component record is referenced by an endpoint
// that is not being removed.
func (s *staged) active(cr *compRecord) bool {
	for _, r := range cr.Refs {
		if e := s.eps[r]; e != nil && e.body.State == stateActive {
			return true
		}
	}
	return false
}

// refresh makes the component records follow the runtime: a component
// that changed gets its new configuration, one that is gone is marked
// Removed (design §4.5). Components of endpoints being removed are left.
func (s *staged) refresh() {
	rt := s.p.c.srv.PubSub()
	for k, cr := range s.comps {
		if cr.Removed || !s.active(cr) {
			continue
		}
		before, _ := encodeComponent(cr)
		if cid, ok := lookupComponent(rt, cr); ok {
			if eo, err := normalizedConfig(rt, pubsub.ComponentKind(cr.Kind), cid); err == nil {
				cr.Config = newerConfig(cr.Config, eo)
			}
		} else {
			cr.Removed = true
		}
		if after, _ := encodeComponent(cr); !bytes.Equal(before, after) {
			s.put[k] = true
		}
	}
}

// batch encodes what s stages.
func (s *staged) batch() (fxstore.Batch, error) {
	if s.p.batchFault != nil {
		return fxstore.Batch{}, s.p.batchFault
	}
	b := fxstore.Batch{Puts: map[string][]byte{}}
	for k, ok := range s.put {
		if !ok {
			continue
		}
		var v []byte
		var err error
		switch {
		case strings.HasPrefix(k, "ep/"):
			r := s.eps[k]
			r.id.Namespaces = s.ns
			v, err = encodeEndpoint(r.id, r.body)
		default:
			cr := s.comps[k]
			cr.Namespaces = s.ns
			if err = s.checkVersion(cr); err == nil {
				v, err = encodeComponent(cr)
			}
		}
		if err != nil {
			return fxstore.Batch{}, err
		}
		b.Puts[k] = v
	}
	for k, ok := range s.del {
		if ok {
			b.Deletes = append(b.Deletes, k)
		}
	}
	slices.Sort(b.Deletes)
	// Drop the puts that change nothing.
	st := s.p.d.State()
	for k, v := range b.Puts {
		if old, ok := st[k]; ok && bytes.Equal(old, v) {
			delete(b.Puts, k)
		}
	}
	b.Deletes = slices.DeleteFunc(b.Deletes, func(k string) bool { _, ok := st[k]; return !ok })
	return b, nil
}

// undo returns the batch that puts the keys of b back as the committed
// state has them.
func (p *persistence) undo(b fxstore.Batch) fxstore.Batch {
	st := p.d.State()
	u := fxstore.Batch{Puts: map[string][]byte{}}
	for _, k := range append(slices.Collect(maps.Keys(b.Puts)), b.Deletes...) {
		if v, ok := st[k]; ok {
			u.Puts[k] = v
		} else {
			u.Deletes = append(u.Deletes, k)
		}
	}
	slices.Sort(u.Deletes)
	return u
}

// --- records from the runtime ------------------------------------------------

// recordOf returns the record of the persistent endpoint e as the runtime
// has it, with the components it references, in their dependency order.
// enabled is its Enabled, state its State.
func (p *persistence) recordOf(e *endpoint, enabled bool, state uint8) (*epRecord, []*compRecord) {
	c := p.c
	c.mu.Lock()
	reader, writer, ownReader, ownWriter := e.reader, e.writer, e.ownReader, e.ownWriter
	nodes := slices.Clone(e.nodes)
	created, modified := e.createdAt, e.modifiedAt
	c.mu.Unlock()
	ns := c.namespaces()
	id := &epIdentity{Namespaces: ns, AC: e.ac.id, Endpoint: e.id, FunctionalEntity: e.fe, Name: e.name, Nodes: nodes}
	body := &epBody{State: state, Enabled: enabled, Preconfigured: !e.created, Folder: e.folder, Mode: int32(e.mode),
		Inputs: e.inputs, Outputs: e.outputs, CleanupTimeout: -1, CreationTime: created, ModificationTime: modified,
		OwnReader: ownReader, OwnWriter: ownWriter}
	if v, ok := val(c.value(c.childID(e.id, "CleanupTimeout"))).(float64); ok {
		body.CleanupTimeout = v
	}
	body.ConnectionManagerURI, _ = val(c.value(c.childID(e.id, "ConnectionManagerApplicationUri"))).(string)
	if eo, ok := val(c.value(c.childID(e.id, "RelatedEndpoint"))).(*ua.ExtensionObject); ok && eo != nil {
		body.Related = binaryBody(eo)
	}
	body.ControlGroups = c.endpointGroups(e)
	slices.SortFunc(body.ControlGroups, func(a, b *ua.NodeID) int { return strings.Compare(a.String(), b.String()) })
	var comps []*compRecord
	rt := c.srv.PubSub()
	add := func(n *ua.NodeID, own, isReader bool) string {
		cid, ok := c.componentOf(n)
		if !ok {
			return ""
		}
		chain := p.chainOf(rt, cid, own, !e.created, isReader)
		for _, cr := range chain {
			switch pubsub.ComponentKind(cr.Kind) {
			case pubsub.KindWriterGroup:
				if g, err := rt.WriterGroupConfig(cr.cid); err == nil {
					id.WriterGroupIDs = append(id.WriterGroupIDs, g.WriterGroupID)
				}
			case pubsub.KindDataSetWriter:
				if w, err := rt.DataSetWriterConfig(cr.cid); err == nil {
					id.DataSetWriterIDs = append(id.DataSetWriterIDs, w.DataSetWriterID)
				}
			default:
			}
		}
		comps = append(comps, chainRecords(chain)...)
		last := chain[len(chain)-1]
		return "pc/" + componentKey(componentPath(pubsub.ComponentKind(last.Kind), last.Path...))
	}
	if reader != nil {
		body.Reader = add(reader, ownReader, true)
	}
	if writer != nil {
		body.Writer = add(writer, ownWriter, false)
	}
	return &epRecord{key: c.keyOf(e.ac, e), id: id, body: body}, comps
}

// chained is a component record with the id of its component.
type chained struct {
	*compRecord
	cid pubsub.ComponentID
}

func chainRecords(ch []chained) []*compRecord {
	out := make([]*compRecord, len(ch))
	for i, c := range ch {
		out[i] = c.compRecord
	}
	return out
}

// chainOf returns the records of the DataSetReader or DataSetWriter cid
// and of what it depends on: its PubSubConnection and group and, for a
// writer, its PublishedDataSet, parents first. own: the endpoint's calls
// created the reader or writer; preset: the endpoint is preconfigured.
func (p *persistence) chainOf(rt *pubsub.PubSub, cid pubsub.ComponentID, own, preset, isReader bool) []chained {
	c := p.c
	info, err := rt.Component(cid)
	if err != nil {
		return nil
	}
	g, err := rt.Component(info.Parent)
	if err != nil {
		return nil
	}
	conn, err := rt.Component(g.Parent)
	if err != nil {
		return nil
	}
	prov := func(id pubsub.ComponentID, created bool) uint8 {
		switch {
		case created:
			return provCreated
		case preset:
			return provPreconfigured
		}
		return provAdopted
	}
	createdByCall := func(id pubsub.ComponentID) bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.created[id]
	}
	rec := func(id pubsub.ComponentID, kind pubsub.ComponentKind, created bool, path ...string) (chained, bool) {
		eo, err := normalizedConfig(rt, kind, id)
		if err != nil {
			return chained{}, false
		}
		return chained{compRecord: &compRecord{Kind: uint8(kind), Path: path, Config: eo, Provenance: prov(id, created)}, cid: id}, true
	}
	var out []chained
	if r, ok := rec(conn.ID, pubsub.KindConnection, createdByCall(conn.ID), conn.Name); ok {
		out = append(out, r)
	}
	if r, ok := rec(g.ID, g.Kind, createdByCall(g.ID), conn.Name, g.Name); ok {
		out = append(out, r)
	}
	if !isReader {
		if dw, err := rt.DataSetWriterConfig(cid); err == nil && dw.DataSetName != "" {
			if pid, ok := rt.Lookup(pubsub.KindPublishedDataSet, pubsub.Root, dw.DataSetName); ok {
				if r, ok := rec(pid, pubsub.KindPublishedDataSet, createdByCall(pid), dw.DataSetName); ok {
					out = append(out, r)
				}
			}
		}
	}
	// The provenance of the reader or writer is that of the component,
	// not of the endpoint writing the record: created when an endpoint
	// that references it owns it (its configuration came with an
	// EstablishConnections call), so that every endpoint restored with it
	// owns it (design §4.2, §4.4).
	if r, ok := rec(cid, info.Kind, own || c.ownedByCall(cid), conn.Name, g.Name, info.Name); ok {
		out = append(out, r)
	}
	return out
}

// normalizedConfig returns the configuration of the component id as a
// component record keeps it: without its children, and disabled, since
// enablement follows the endpoints (design §4.4).
func normalizedConfig(rt *pubsub.PubSub, kind pubsub.ComponentKind, id pubsub.ComponentID) (*ua.ExtensionObject, error) {
	var v any
	switch kind {
	case pubsub.KindConnection:
		cfg, err := rt.ConnectionConfig(id)
		if err != nil {
			return nil, err
		}
		cfg.WriterGroups, cfg.ReaderGroups, cfg.Enabled = nil, nil, false
		v = cfg
	case pubsub.KindWriterGroup:
		cfg, err := rt.WriterGroupConfig(id)
		if err != nil {
			return nil, err
		}
		cfg.DataSetWriters, cfg.Enabled = nil, false
		v = groupRecord(rt, id, cfg)
	case pubsub.KindReaderGroup:
		cfg, err := rt.ReaderGroupConfig(id)
		if err != nil {
			return nil, err
		}
		cfg.DataSetReaders, cfg.Enabled = nil, false
		v = cfg
	case pubsub.KindDataSetWriter:
		cfg, err := rt.DataSetWriterConfig(id)
		if err != nil {
			return nil, err
		}
		cfg.Enabled = false
		v = cfg
	case pubsub.KindDataSetReader:
		cfg, err := rt.DataSetReaderConfig(id)
		if err != nil {
			return nil, err
		}
		cfg.Enabled = false
		v = cfg
	case pubsub.KindPublishedDataSet:
		cfg, err := rt.PublishedDataSetConfig(id)
		if err != nil {
			return nil, err
		}
		v = cfg
	default:
		return nil, fmt.Errorf("fxserver: component kind %v", kind)
	}
	return ua.NewExtensionObject(v), nil
}

// lookupComponent finds the component of a record in the runtime by its
// path.
func lookupComponent(rt *pubsub.PubSub, cr *compRecord) (pubsub.ComponentID, bool) {
	kind := pubsub.ComponentKind(cr.Kind)
	switch {
	case kind == pubsub.KindPublishedDataSet && len(cr.Path) == 1:
		return rt.Lookup(kind, pubsub.Root, cr.Path[0])
	case kind == pubsub.KindConnection && len(cr.Path) == 1:
		return rt.Lookup(kind, pubsub.Root, cr.Path[0])
	case (kind == pubsub.KindWriterGroup || kind == pubsub.KindReaderGroup) && len(cr.Path) == 2:
		conn, ok := rt.Lookup(pubsub.KindConnection, pubsub.Root, cr.Path[0])
		if !ok {
			return 0, false
		}
		return rt.Lookup(kind, conn, cr.Path[1])
	case (kind == pubsub.KindDataSetWriter || kind == pubsub.KindDataSetReader) && len(cr.Path) == 3:
		groupKind := pubsub.KindWriterGroup
		if kind == pubsub.KindDataSetReader {
			groupKind = pubsub.KindReaderGroup
		}
		_, _, id, ok := lookupPath(rt, groupKind, kind, cr.Path[0], cr.Path[1], cr.Path[2])
		return id, ok
	}
	return 0, false
}

// restoredConfig returns the configuration a restore adds: without the layout
// of the GroupVersion.
func restoredConfig(cr *compRecord) any {
	if g, ok := configValue(cr).(*ua.WriterGroupDataType); ok {
		return pubsub.WithGroupLayout(g, nil)
	}
	return configValue(cr)
}

// configValue returns the decoded configuration of a component record.
func configValue(cr *compRecord) any {
	if cr == nil {
		return nil
	}
	return extensionValue(cr.Config)
}

// sameConfig reports whether two component configurations are equal, whatever
// the GroupVersion of a WriterGroup, which follows its layout (Part 14
// §6.3.1.1.2).
func sameConfig(a, b *ua.ExtensionObject) bool {
	ab, err1 := ua.Encode(versionless(a))
	bb, err2 := ua.Encode(versionless(b))
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

// --- the commit point of EstablishConnections ---------------------------------

// persist writes the records of the persistent endpoints the call x
// touched, and the component records that follow the runtime, in one
// Apply: the commit point of design §4.3. It reports whether the call goes
// on; when it does not, it set the results.
func (x *call) persist() bool {
	p := x.c.pers
	if p == nil || x.persisted {
		return true
	}
	x.persisted = true
	enable := x.req.CommandMask&uafx.EnableCommunicationCmd != 0
	if enable {
		// The existing endpoints EnableCommunicationCmd is about to enable,
		// resolved here as the command would.
		for _, el := range x.els {
			if el.ep == nil && el.cfg.ConnectionEndpoint != nil && el.cfg.ConnectionEndpoint.Parameter == nil {
				x.endpointOf(el)
			}
		}
	}
	if !p.lock() {
		x.failPersist(nil, ua.StatusBadResourceUnavailable)
		return false
	}
	// Every return releases the gate; the defer releases it should the
	// code below panic. A Store that panics or ends its goroutine in Apply
	// is an error of the Domain (unknown outcome), handled below.
	unlock := sync.OnceFunc(p.unlock)
	defer unlock()
	var undo fxstore.Batch
	s := p.begin()
	var first *element
	now := time.Now()
	// touched get the ModificationTime of their new records once they are
	// committed, not before.
	var touched []*endpoint
	for _, el := range x.els {
		e := el.ep
		if e == nil || !e.persistent {
			continue
		}
		x.c.mu.Lock()
		pending := e.removePending
		x.c.mu.Unlock()
		if pending {
			// Never written back as Active (endpointOf refuses it).
			unlock()
			x.failPersist(el, ua.StatusBadInvalidState)
			return false
		}
		if first == nil {
			first = el
		}
		on := enable
		if old := p.eps[x.c.keyOf(e.ac, e)]; old != nil && !enable {
			on = old.body.Enabled
		}
		r, comps := p.recordOf(e, on, stateActive)
		r.id.Components, r.id.Paths = compKeys(comps)
		if old := p.eps[r.key]; old != nil {
			// The ModificationTime changes only with the record.
			r.body.ModificationTime = old.body.ModificationTime
			ob, _ := encodeEndpoint(old.id, old.body)
			nb, _ := encodeEndpoint(r.id, r.body)
			if !bytes.Equal(ob, nb) {
				r.body.ModificationTime = now
				touched = append(touched, e)
			}
		} else if !e.created {
			// A preconfigured endpoint the call made persistent: a
			// modification (Part 81 Table 74).
			r.body.ModificationTime = now
			touched = append(touched, e)
		}
		s.putEndpoint(r, comps)
	}
	s.refresh()
	b, err := s.batch()
	if err == nil && b.Empty() {
		unlock()
		return true
	}
	if err != nil {
		unlock()
		x.c.log.Error("uafx: the records of a call do not encode", "error", err)
		x.failPersist(first, ua.StatusBadInternalError)
		return false
	}
	undo = p.undo(b)
	x.c.crashPoint("establish.before-commit")
	ctx, cancel := p.ctx()
	o, err := p.apply(ctx, b)
	cancel()
	switch o {
	case fxstore.Committed:
		p.reload()
		unlock()
		for _, e := range touched {
			x.c.mu.Lock()
			old := e.modifiedAt
			x.c.mu.Unlock()
			if x.untouch == nil {
				x.untouch = map[*endpoint]time.Time{}
			}
			if _, ok := x.untouch[e]; !ok {
				x.untouch[e] = old
			}
			x.c.touch(e, now)
		}
		x.compensate = &undo
		x.c.crashPoint("establish.after-commit")
		return true
	case fxstore.NotCommitted:
		unlock()
		x.c.log.Warn("uafx: the records of a call were not committed", "error", err)
		x.failPersist(first, ua.StatusBadResourceUnavailable)
		return false
	default:
		// Unknown: the call is rolled back, and the store is made to
		// follow once the outcome is known (design §4.3, §3.3).
		ctx, cancel := p.ctx()
		p.requireLocked(ctx, undo, "uafx: the outcome of the records of a call is unknown; the store is fenced until it is settled", "error", err)
		cancel()
		unlock()
		x.failPersist(first, ua.StatusBadInternalError)
		return false
	}
}

// failPersist sets the results of a call whose commit point failed: sc in
// the result of the first persistent endpoint, Bad_NothingToDo in those of
// the others (design §4.3, C3-D13). The result is that of the command the
// commit point stands for: ConnectionEndpointResult when the call has
// CreateConnectionEndpointCmd (Part 81 Table 12), else
// EnableCommunicationResult when it has EnableCommunicationCmd (Table 17;
// the commit point comes right before it), else CommunicationLinksResult
// for SetCommunicationConfigurationCmd (Table 16). A call with none of
// them (control or ConfigurationData of an existing endpoint only) has its
// failure in ConnectionEndpointResult, the result of the endpoint itself.
func (x *call) failPersist(first *element, sc ua.StatusCode) {
	m := x.req.CommandMask
	for _, el := range x.els {
		if el.ep == nil || !el.ep.persistent {
			continue
		}
		if first == nil {
			first = el // nil: the first persistent endpoint
		}
		r := &el.res.ConnectionEndpointResult
		switch {
		case m&uafx.CreateConnectionEndpointCmd != 0:
		case m&uafx.EnableCommunicationCmd != 0:
			r = &el.res.EnableCommunicationResult
		case m&uafx.SetCommunicationConfigurationCmd != 0 && el.cfg.CommunicationLinks != nil:
			r = &el.res.CommunicationLinksResult
		}
		if el == first {
			*r = sc
		} else {
			*r = ua.StatusBadNothingToDo
		}
	}
}

// uncommit puts the records a committed call wrote back as they were: the
// call is rolled back after its commit point (design §4.3). It is owed
// when it does not commit.
func (x *call) uncommit() {
	p := x.c.pers
	if p == nil || x.compensate == nil {
		return
	}
	held := p.lockOwed()
	ctx, cancel := p.ctx()
	p.keepVersions(*x.compensate)
	p.requireLocked(ctx, *x.compensate, "uafx: the records of a rolled back call are owed; the store is fenced until they are written")
	cancel()
	p.reload()
	x.compensate = nil
	p.unlockOwed(held)
	// The records are back with their ModificationTimes, and so are the
	// endpoints' (Part 81 Table 74: Diagnostics and the store agree).
	for e, old := range x.untouch {
		x.c.touch(e, old)
	}
	x.untouch = nil
}

// --- CloseConnections of a persistent endpoint ------------------------------

// closePersistent closes the persistent endpoint e: the intent is made
// durable first, then the runtime acts (design §4.4, C3-D8).
func (c *Connections) closePersistent(e *endpoint, remove bool) ua.StatusCode {
	p := c.pers
	if !remove {
		return c.disablePersistent(e)
	}
	unknown := false
	c.mu.Lock()
	pending := e.removePending
	c.mu.Unlock()
	if !pending {
		if !p.lock() {
			return ua.StatusBadResourceUnavailable
		}
		s := p.begin()
		r, comps := p.recordOf(e, false, stateRemovePending)
		if old := p.eps[r.key]; old != nil {
			r.body.ModificationTime = old.body.ModificationTime
		}
		s.putEndpoint(r, comps)
		b, err := s.batch()
		if err != nil {
			p.unlock()
			return ua.StatusBadInternalError
		}
		c.crashPoint("close.before-intent")
		ctx, cancel := p.ctx()
		o, err := p.apply(ctx, b)
		cancel()
		switch o {
		case fxstore.Committed:
			p.reload()
		case fxstore.NotCommitted:
			p.unlock()
			c.log.Warn("uafx: CloseConnections: the removal was not committed", "endpoint", e.id, "error", err)
			return ua.StatusBadResourceUnavailable
		default:
			unknown = true
			c.log.Warn("uafx: CloseConnections: the outcome of the removal is unknown; it is completed anyway", "endpoint", e.id, "error", err)
		}
		p.unlock()
		c.mu.Lock()
		e.removePending = true
		c.mu.Unlock()
		c.crashPoint("close.after-intent")
	}
	if sc := c.closeEndpoint(e, true); sc != ua.StatusOK {
		return sc
	}
	c.crashPoint("close.after-runtime")
	held := p.lockOwed()
	s := p.begin()
	key := c.keyOf(e.ac, e)
	if s.eps[key] == nil {
		// The intent is not in the committed state (its outcome is
		// unknown): the record to delete is the one the intent wrote.
		r, comps := p.recordOf(e, false, stateRemovePending)
		s.putEndpoint(r, comps)
	}
	s.dropEndpoint(key)
	b, err := s.batch()
	if err == nil && !b.Empty() {
		ctx, cancel := p.ctx()
		p.requireLocked(ctx, b, "uafx: CloseConnections: the deletion of the record is owed", "endpoint", e.id)
		cancel()
	}
	p.reload()
	p.unlockOwed(held)
	c.mu.Lock()
	e.persistent, e.removePending = false, false
	c.mu.Unlock()
	if !e.created {
		c.write(c.childID(e.id, "IsPersistent"), false)
	}
	if unknown {
		return ua.StatusBadInternalError
	}
	return ua.StatusOK
}

// disablePersistent is CloseConnections with Remove FALSE of the persistent
// endpoint e: the record gets Enabled FALSE, then the runtime disables
// (design §4.4).
func (c *Connections) disablePersistent(e *endpoint) ua.StatusCode {
	p := c.pers
	c.mu.Lock()
	pending := e.removePending
	c.mu.Unlock()
	if pending {
		// The removal is durable: the record stays RemovePending (never
		// Active again); the runtime disables what is left. The next
		// close with Remove, or the next start, completes the removal.
		return c.closeEndpoint(e, false)
	}
	if !p.lock() {
		return ua.StatusBadResourceUnavailable
	}
	s := p.begin()
	r, comps := p.recordOf(e, false, stateActive)
	now := time.Now()
	if old := p.eps[r.key]; old != nil {
		r.body.ModificationTime = old.body.ModificationTime
		if old.body.Enabled {
			r.body.ModificationTime = now
		}
	}
	s.putEndpoint(r, comps)
	b, err := s.batch()
	if err != nil {
		p.unlock()
		return ua.StatusBadInternalError
	}
	unknown := false
	if !b.Empty() {
		c.crashPoint("disable.before-intent")
		ctx, cancel := p.ctx()
		o, err := p.apply(ctx, b)
		cancel()
		switch o {
		case fxstore.Committed:
			p.reload()
		case fxstore.NotCommitted:
			p.unlock()
			c.log.Warn("uafx: CloseConnections: the disable was not committed", "endpoint", e.id, "error", err)
			return ua.StatusBadResourceUnavailable
		default:
			// Disable anyway (the safe direction); the store follows once
			// the outcome is known.
			unknown = true
			ctx, cancel := p.ctx()
			p.requireLocked(ctx, b, "uafx: CloseConnections: the outcome of the disable is unknown; disabled anyway", "endpoint", e.id, "error", err)
			cancel()
		}
	}
	p.unlock()
	if r.body.ModificationTime.Equal(now) {
		c.touch(e, now)
	}
	c.crashPoint("disable.after-intent")
	sc := c.closeEndpoint(e, false)
	if unknown {
		return ua.StatusBadInternalError
	}
	return sc
}

// --- settling ------------------------------------------------------------------

// settle runs one settling attempt of a fenced domain when it is due, with
// a bounded backoff (design §3.3). The monitor calls it.
func (p *persistence) settle(now time.Time) {
	// A write in progress settles first; the next tick tries again.
	if !p.tryLock() {
		return
	}
	defer p.unlock()
	if !p.d.Status().Fenced || now.Before(p.next) {
		return
	}
	ctx, cancel := p.ctx()
	var ok bool
	var err error
	hook := p.beforeReload
	p.settling = true
	defer func() { p.settling = false }()
	p.outside(func() {
		ok, err = p.d.Settle(ctx)
		if hook != nil {
			hook()
		}
	})
	cancel()
	if !ok && permanentStoreError(err) {
		// A required write that can never commit was dropped: the
		// records do not follow the runtime there. The in-memory view
		// follows the store; the remaining writes go on at once.
		p.divergedLocked(err)
		p.reload()
		p.backoff, p.next = 0, time.Time{}
		return
	}
	if ok {
		p.backoff, p.next = 0, time.Time{}
		p.reload()
		p.c.log.Info("uafx: the persistent ConnectionEndpoints store is settled")
		return
	}
	p.backoff = min(max(2*p.backoff, 100*time.Millisecond), 30*time.Second)
	p.next = now.Add(p.backoff)
	p.c.log.Warn("uafx: the persistent ConnectionEndpoints store is still fenced", "error", err, "retry", p.backoff)
}

// requireLocked writes b with Domain.Require and logs what does not
// commit: owed (with attrs) for a write the store owes and settles, or, for
// one it refuses for good (fxstore.ErrLimit, fxstore.ErrInvalidKey), that
// the store diverges from the runtime (divergedLocked). The caller holds
// p.mu.
func (p *persistence) requireLocked(ctx context.Context, b fxstore.Batch, owed string, attrs ...any) {
	var o fxstore.Outcome
	var err error
	p.outside(func() { o, err = p.d.Require(ctx, b) })
	switch {
	case o == fxstore.Committed:
	case permanentStoreError(err):
		p.divergedLocked(err, attrs...)
	default:
		if err != nil {
			attrs = append(attrs, "require", err)
		}
		p.c.log.Warn(owed, attrs...)
	}
}

// permanentStoreError reports whether err is a write the store can never
// commit: over its Limits (fxstore.ErrLimit) or with a key the domain does
// not take (fxstore.ErrInvalidKey, a bug of this package). Such a write is
// neither owed nor does it fence the domain.
func permanentStoreError(err error) bool {
	return errors.Is(err, fxstore.ErrLimit) || errors.Is(err, fxstore.ErrInvalidKey)
}

// divergedLocked reports a write the store refused for good: the records
// no longer follow the runtime (PersistenceStatus.Diverged). The caller
// holds p.mu.
func (p *persistence) divergedLocked(err error, attrs ...any) {
	p.diverged++
	p.c.log.Error("uafx: a persistent ConnectionEndpoints record cannot be written; the store diverges from the runtime until a later write or a restart replaces it",
		append(attrs, "error", err)...)
}

// fenced reports whether the domain is fenced.
func (p *persistence) fenced() bool { return p.d.Status().Fenced }

// PersistenceStatus is the state of the persistent ConnectionEndpoints of a
// server.
type PersistenceStatus struct {
	// Enabled: the connections have a store (ConnectionOptions.Store).
	Enabled bool
	// Durability is what the store survives, when it says.
	Durability fxstore.Durability
	// Store is the state of the records in the store: its revision and
	// whether a write with an unknown outcome or an owed write fences it.
	// It is fenced until the numbers below, Connections.Quarantined and
	// Connections.StoredVariables follow the settled store.
	Store fxstore.DomainStatus
	// Restored are the endpoints the start restored.
	Restored []*ua.NodeID
	// Records is the number of persistent endpoints in the store.
	Records int
	// Quarantined is the number of quarantined records.
	Quarantined int
	// Diverged is the number of required writes the store refused for
	// good since the start (fxstore.ErrLimit, fxstore.ErrInvalidKey): a
	// change the runtime made that the records do not follow. The store
	// is not fenced for them.
	Diverged int
	// StoredVariables is the number of configuration Variables stored
	// with SetStoredVariables, or by SetConfigurationDataCmd for a
	// persistent endpoint (Part 81 §6.4.6.3, §6.2.4.3.7).
	StoredVariables int
	// StoredNotApplied is the number of them the start did not apply
	// (a namespace or the Variable is missing, the Variable is
	// NonVolatile or of another type, or ApplyStoredValue refused the
	// value) and that were not stored again, cleared or discarded since;
	// their records stay (Connections.StoredNotApplied).
	StoredNotApplied int
}

// Persistence returns the state of the persistent ConnectionEndpoints.
func (c *Connections) Persistence() PersistenceStatus {
	p := c.pers
	if p == nil {
		return PersistenceStatus{}
	}
	var dur fxstore.Durability
	if d, ok := c.opts.Store.(interface{ Durability() fxstore.Durability }); ok {
		dur = d.Durability() // the application's code: with no lock held
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.d.Status()
	st.Fenced = st.Fenced || p.settling
	return PersistenceStatus{Enabled: true, Store: st, Restored: slices.Clone(p.restored),
		Records: len(p.eps), Quarantined: len(p.quar), Diverged: p.diverged,
		StoredVariables: len(p.vars), StoredNotApplied: len(p.notApplied), Durability: dur}
}

// touch sets the ModificationTime of e.
func (c *Connections) touch(e *endpoint, t time.Time) {
	c.mu.Lock()
	e.modifiedAt = t
	n := e.modNode
	c.mu.Unlock()
	if n != nil {
		c.write(n, t)
	}
}

// crashPoint runs the crash hook of the tests at a point of the
// protocols.
func (c *Connections) crashPoint(name string) {
	if f := c.crash.Load(); f != nil {
		(*f)(name)
	}
}
