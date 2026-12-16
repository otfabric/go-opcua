// SPDX-License-Identifier: MIT

package fxserver

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/otfabric/go-opcua/internal/methodargs"
	"github.com/otfabric/go-opcua/internal/modulechange"
	"github.com/otfabric/go-opcua/internal/modulemethod"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx"
	"github.com/otfabric/go-opcua/uafx/fxacid"
	"github.com/otfabric/go-opcua/uafx/fxmethod"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// The storage of configuration Variables (OPC 10000-81 §5.4, §6.4.6): with
// a Store, the ConfigurationData folder of every FunctionalEntity has the
// Methods SetStoredVariables, ClearStoredVariables and ListStoredVariables
// (§6.4.6.3 to §6.4.6.5; §6.4.6.2: "If storage is supported, [all three]
// shall be supported"), and EnableConnections applies the stored values
// again at the start ("The FunctionalEntity shall apply the stored values to
// the configuration variables after a power cycle", §6.4.6.3). The records
// are in the "ac" namespace of the store, beside those of the endpoints:
//
//	sv/<variable>  a stored configuration Variable
//
// <variable> is the hex SHA-256 prefix of its URI-qualified NodeId, so that
// the key does not depend on a namespace index; the record carries the
// NamespaceArray it was written with, and its NodeIds (the Variable's and
// those in its value) are mapped to the server's at load, as those of the
// endpoint records (design §4.8).

// storedRecord is the record of a stored configuration Variable.
type storedRecord struct {
	Namespaces []string
	// Variable is the configuration Variable.
	Variable *ua.NodeID
	// Value is its value when it was stored.
	Value *ua.Variant
}

// storedVar is a decoded stored record.
type storedVar struct {
	key string
	rec *storedRecord
	// mapped: the namespaces of the record are in the server and rec has
	// the server's indexes; else rec is as written.
	mapped bool
}

// storedMethods are the Methods of the storage of a ConfigurationData
// folder with their declarations in the ConfigurationDataFolderType (Part
// 81 §6.4.6.2 Table 49).
var storedMethods = []struct {
	name string
	decl uint32
}{
	{"SetStoredVariables", fxacid.ConfigurationDataFolderTypeSetStoredVariables},
	{"ClearStoredVariables", fxacid.ConfigurationDataFolderTypeClearStoredVariables},
	{"ListStoredVariables", fxacid.ConfigurationDataFolderTypeListStoredVariables},
}

func encodeStored(r *storedRecord) ([]byte, error) {
	b, err := ua.Encode(r)
	if err != nil {
		return nil, err
	}
	return appendPart([]byte{recordFormat}, b), nil
}

// decodeStored decodes a stored record; the store is not trusted.
func decodeStored(v []byte) (*storedRecord, error) {
	if len(v) < 1 || v[0] != recordFormat {
		return nil, fmt.Errorf("%w: format", errRecord)
	}
	b, rest, err := readPart(v[1:])
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing data", errRecord)
	}
	r := new(storedRecord)
	if err := decodeExact(b, r); err != nil {
		return nil, err
	}
	if isNull(r.Variable) {
		return nil, fmt.Errorf("%w: no Variable", errRecord)
	}
	return r, nil
}

// storedKey is the record key of the stored Variable n.
func storedKey(n *ua.NodeID, namespaces []string) string {
	return "sv/" + hashKey(qualified(n, namespaces))
}

// loadStoredLocked decodes the stored record v of the key k into the
// mirror, in the namespaces cur. A record that does not decode is left:
// openPersistence quarantined it. The caller holds p.mu.
func (p *persistence) loadStoredLocked(k string, v []byte, cur []string) {
	r, err := decodeStored(v)
	if err != nil {
		return
	}
	sv := &storedVar{key: k, rec: r, mapped: true}
	if m := newRemapper(r.Namespaces, cur); !m.identity() && (m.remap(r) != nil) {
		// As written: the remap may have changed some.
		sv.rec, _ = decodeStored(v)
		sv.mapped = false
	} else {
		r.Namespaces = cur
	}
	p.vars[k] = sv
}

// --- the Methods ----------------------------------------------------------

// setupStorage gives the ConfigurationData folder of every FunctionalEntity
// and SubFunctionalEntity the Methods of the storage (Part 81 §6.4.6.2),
// adding those the instance has not, and serves them.
func (c *Connections) setupStorage() error {
	for _, ac := range c.acs {
		for _, fe := range c.functionalEntities(ac) {
			folder := c.childID(fe, "ConfigurationData")
			if folder == nil {
				continue
			}
			for _, m := range storedMethods {
				mid, err := c.storageMethod(folder, m.name, m.decl)
				if err != nil {
					return err
				}
				if h := c.storedHandler(fe, m.name); m.name == "ListStoredVariables" {
					modulemethod.Register(c.srv, folder, mid, h)
				} else {
					modulemethod.RegisterAudited(c.srv, folder, mid, h, nil)
				}
			}
		}
	}
	return nil
}

// storageMethod returns the Method name of the ConfigurationData folder,
// adding it, with the InputArguments and OutputArguments of its
// declaration decl, when the folder has none.
func (c *Connections) storageMethod(folder *ua.NodeID, name string, decl uint32) (*ua.NodeID, error) {
	mid := c.childID(folder, name)
	if mid == nil {
		mid = ua.NewStringNodeID(folder.Namespace(), "uafx-sv:"+folder.String()+"."+name)
		ns, err := namespaceOf(c.srv, int(folder.Namespace()))
		if err != nil || c.node(mid) != nil {
			return nil, fmt.Errorf("%w: the %s Method of %v cannot be added", ErrConnections, name, folder)
		}
		m := server.NewNode(mid, server.Attributes{
			ua.AttributeIDNodeClass:      server.DataValueFromValue(uint32(ua.NodeClassMethod)),
			ua.AttributeIDBrowseName:     server.DataValueFromValue(&ua.QualifiedName{NamespaceIndex: c.ns.AC, Name: name}),
			ua.AttributeIDDisplayName:    server.DataValueFromValue(ua.NewLocalizedText(name)),
			ua.AttributeIDDescription:    server.DataValueFromValue(&ua.LocalizedText{}),
			ua.AttributeIDExecutable:     server.DataValueFromValue(true),
			ua.AttributeIDUserExecutable: server.DataValueFromValue(true),
		}, []*ua.ReferenceDescription{}, nil)
		ns.AddNode(m)
		c.node(folder).AddRef(m, server.RefTypeIDHasComponent, true)
	}
	return mid, c.ensureArguments(mid, decl)
}

func (c *Connections) storedHandler(fe *ua.NodeID, name string) server.MethodHandler {
	return func(ctx context.Context, _, _ *ua.NodeID, args []*ua.Variant) ([]*ua.Variant, ua.StatusCode) {
		if name == "ListStoredVariables" {
			return c.listStored(ctx, fe)
		}
		var set fxmethod.ConfigurationDataFolderTypeSetStoredVariablesInput
		var clear fxmethod.ConfigurationDataFolderTypeClearStoredVariablesInput
		store := name == "SetStoredVariables"
		var sc ua.StatusCode
		if store {
			sc = methodargs.Unpack(ctx, fxmethod.ConfigurationDataFolderTypeSetStoredVariables, args, &set)
		} else {
			sc = methodargs.Unpack(ctx, fxmethod.ConfigurationDataFolderTypeClearStoredVariables, args, &clear)
		}
		if sc != ua.StatusOK {
			return nil, sc
		}
		// Ordered with the connection Methods, which write the store too,
		// and with Close: nothing writes the store after it.
		if sc := c.lockCall(ctx); sc != ua.StatusOK {
			return nil, sc
		}
		defer c.unlockCall()
		if c.closed.Load() {
			return nil, ua.StatusBadInvalidState
		}
		var res []ua.StatusCode
		if store {
			res, sc = c.storeLocked(ctx, fe, set.VariablesToStore)
		} else {
			res, sc = c.clearLocked(ctx, fe, clear.VariablesToClear)
		}
		if sc.Uint32()&0x80000000 != 0 {
			return nil, sc
		}
		// Both Methods have the output argument Results.
		out := fxmethod.ConfigurationDataFolderTypeSetStoredVariablesOutput{Results: res}
		return out.Pack(), sc
	}
}

// nonVolatile reports whether the NonVolatile bit of the AccessLevelEx of
// the Variable n is set (OPC 10000-3 §8.58): it keeps its value over a
// power cycle by itself (Part 81 §5.4).
func (c *Connections) nonVolatile(n *ua.NodeID) bool {
	node := c.node(n)
	if node == nil {
		return false
	}
	av, err := node.Attribute(ua.AttributeIDAccessLevelEx)
	if err != nil || av.Value == nil || av.Value.Value == nil {
		return false
	}
	// AccessLevelExType is a UInt32 (OPC 10000-3 §8.58).
	bits, _ := av.Value.Value.Value().(uint32)
	return ua.AccessLevelExType(bits)&ua.AccessLevelExTypeNonVolatile != 0
}

// storeLocked is SetStoredVariables of the ConfigurationData of fe and its
// SubFunctionalEntities (Part 81 §6.4.6.3): it stores the current values of
// the Variables nodes in one Apply. Each Variable gets Bad_InvalidArgument
// when it is not a configuration Variable of fe, Bad_NotSupported when it is
// NonVolatile, is not a node the server holds (a Variable of a NameSpace
// such as a MapNamespace, whose value the server neither keeps nor can
// apply again) or has a value that does not encode, Bad_ResourceUnavailable when the store did not commit the
// write (over its Limits, fenced or failed: "There are not enough resources
// to store this Variable", Table 52), and the status of the refused write
// when the caller may not write it (server.CheckWriteValue; library
// interpretation: what is stored is written at the next start); the status is Good, or Uncertain when
// one of them is Bad (Table 51). A write whose outcome is unknown stores
// nothing, once it is settled, and the call is Bad_InternalError (library
// interpretation: Table 51 has no Bad code; decision C3-D13, as for the
// endpoints). The caller holds c.call.
func (c *Connections) storeLocked(ctx context.Context, fe *ua.NodeID, nodes []*ua.NodeID) ([]ua.StatusCode, ua.StatusCode) {
	p := c.pers
	res := make([]ua.StatusCode, len(nodes))
	vars := c.folderVariables(fe, "ConfigurationData")
	ns := c.namespaces()
	puts := map[string][]byte{}
	var stored []int
	for i, n := range nodes {
		switch {
		case n == nil || !vars[n.String()]:
			res[i] = ua.StatusBadInvalidArgument
			continue
		case c.node(n) == nil || c.nonVolatile(n):
			res[i] = ua.StatusBadNotSupported
			continue
		}
		if sc := c.srv.CheckWriteValue(ctx, n); sc != ua.StatusOK {
			res[i] = sc
			continue
		}
		v := c.value(n)
		if v == nil {
			v = &ua.Variant{}
		}
		b, err := encodeStored(&storedRecord{Namespaces: ns, Variable: n, Value: v})
		if err != nil {
			c.log.Warn("uafx: SetStoredVariables: the value does not encode", "variable", n, "error", err)
			res[i] = ua.StatusBadNotSupported
			continue
		}
		puts[storedKey(n, ns)] = b
		stored = append(stored, i)
	}
	if len(puts) > 0 {
		sc := ua.StatusBadResourceUnavailable
		if p.lock() {
			sc = p.writeStoredLocked(fxstore.Batch{Puts: puts}, "SetStoredVariables")
			p.unlock()
		}
		switch sc {
		case ua.StatusOK:
		case ua.StatusBadResourceUnavailable:
			for _, i := range stored {
				res[i] = sc
			}
		default:
			return nil, sc
		}
	}
	return res, storageStatus(res)
}

// clearLocked is ClearStoredVariables (Part 81 §6.4.6.4): it deletes the
// records of the Variables nodes in one Apply. Each gets
// Bad_InvalidArgument when it is not a configuration Variable of fe,
// Bad_NotSupported when it is NonVolatile or has no record (§6.4.6.4), and
// the status of the refused write when the caller may not write it, as
// storeLocked. A
// write that does not commit clears nothing and the call is
// Bad_ResourceUnavailable, one whose outcome is unknown clears nothing once
// it is settled and the call is Bad_InternalError (library interpretation:
// the clause has no Bad code for the call; decision C3-D13). The caller
// holds c.call.
func (c *Connections) clearLocked(ctx context.Context, fe *ua.NodeID, nodes []*ua.NodeID) ([]ua.StatusCode, ua.StatusCode) {
	p := c.pers
	res := make([]ua.StatusCode, len(nodes))
	vars := c.folderVariables(fe, "ConfigurationData")
	ns := c.namespaces()
	mayWrite := make([]ua.StatusCode, len(nodes))
	for i, n := range nodes {
		if n != nil && vars[n.String()] {
			mayWrite[i] = c.srv.CheckWriteValue(ctx, n)
		}
	}
	if !p.lock() {
		return nil, ua.StatusBadResourceUnavailable
	}
	defer p.unlock()
	var dels []string
	for i, n := range nodes {
		switch {
		case n == nil || !vars[n.String()]:
			res[i] = ua.StatusBadInvalidArgument
			continue
		case c.nonVolatile(n):
			res[i] = ua.StatusBadNotSupported
			continue
		}
		k := storedKey(n, ns)
		if p.vars[k] == nil {
			res[i] = ua.StatusBadNotSupported
			continue
		}
		if mayWrite[i] != ua.StatusOK {
			res[i] = mayWrite[i]
			continue
		}
		if !slices.Contains(dels, k) {
			dels = append(dels, k)
		}
	}
	if len(dels) > 0 {
		slices.Sort(dels)
		if sc := p.writeStoredLocked(fxstore.Batch{Deletes: dels}, "ClearStoredVariables"); sc != ua.StatusOK {
			return nil, sc
		}
	}
	return res, storageStatus(res)
}

// writeStoredLocked writes b, the records of a change of the storage, in one
// Apply: Good when it commits, Bad_ResourceUnavailable when it definitely
// did not commit, Bad_InternalError when its outcome is unknown (decision
// C3-D13). Then nothing changed: a write with an unknown outcome is undone
// once it is settled (the undo is owed, design §3.3). The caller holds
// p.lock.
func (p *persistence) writeStoredLocked(b fxstore.Batch, op string) ua.StatusCode {
	st := p.d.State()
	changed := append(sortedKeys(b.Puts), b.Deletes...)
	for k, v := range b.Puts {
		if old, ok := st[k]; ok && string(old) == string(v) {
			delete(b.Puts, k)
		}
	}
	if b.Empty() {
		return ua.StatusOK
	}
	undo := p.undo(b)
	p.c.crashPoint("stored.before-commit")
	ctx, cancel := p.ctx()
	o, err := p.apply(ctx, b)
	cancel()
	switch o {
	case fxstore.Committed:
		p.reload()
		for _, k := range changed {
			delete(p.notApplied, k)
		}
		p.c.crashPoint("stored.after-commit")
		return ua.StatusOK
	case fxstore.NotCommitted:
		p.c.log.Warn("uafx: "+op+": the stored Variables were not committed", "error", err)
		return ua.StatusBadResourceUnavailable
	default:
		ctx, cancel := p.ctx()
		p.requireLocked(ctx, undo, "uafx: "+op+": the outcome of the stored Variables is unknown; the store is fenced until it is settled, then the change is undone", "error", err)
		cancel()
		return ua.StatusBadInternalError
	}
}

// storageStatus is the status of a storage Method with the results res:
// Uncertain when one is Bad (Part 81 §6.4.6.3 Table 51, §6.4.6.4).
func storageStatus(res []ua.StatusCode) ua.StatusCode {
	for _, sc := range res {
		if sc != ua.StatusOK {
			return ua.StatusUncertain
		}
	}
	return ua.StatusOK
}

// listStored is ListStoredVariables (Part 81 §6.4.6.5): the stored
// Variables of the ConfigurationData of fe and its SubFunctionalEntities
// with their stored values, ordered by NodeId. A Variable the caller may
// not read with the Read service (server.ReadValue) is left out, so that a
// caller does not learn a value it may not read (library interpretation:
// the clause does not say).
func (c *Connections) listStored(ctx context.Context, fe *ua.NodeID) ([]*ua.Variant, ua.StatusCode) {
	vars := c.folderVariables(fe, "ConfigurationData")
	p := c.pers
	p.mu.Lock()
	var recs []*storedRecord
	for _, k := range sortedKeys(p.vars) {
		if sv := p.vars[k]; sv.mapped && vars[sv.rec.Variable.String()] {
			recs = append(recs, sv.rec)
		}
	}
	p.mu.Unlock()
	slices.SortFunc(recs, func(a, b *storedRecord) int { return strings.Compare(a.Variable.String(), b.Variable.String()) })
	out := fxmethod.ConfigurationDataFolderTypeListStoredVariablesOutput{StoredVariables: []*ua.ExtensionObject{}}
	for _, r := range recs {
		if _, sc := c.srv.ReadValue(ctx, r.Variable); sc != ua.StatusOK {
			continue
		}
		eo, err := uafx.EncodeStructure(&uafx.NodeIDValuePair{Key: &uafx.NodeIDArray{Node: r.Variable}, Value: r.Value}, uafx.NamespaceIndexes{Data: c.ns.Data})
		if err == nil {
			err = c.opts.failListEncode
		}
		if err != nil {
			c.log.Error("uafx: ListStoredVariables: a stored value does not encode", "variable", r.Variable, "error", err)
			return nil, ua.StatusBadInternalError
		}
		out.StoredVariables = append(out.StoredVariables, eo)
	}
	return out.Pack(), ua.StatusOK
}

// --- SetConfigurationDataCmd of a persistent endpoint -----------------------

// storeConfiguration stores the Variables SetConfigurationDataCmd wrote for
// the persistent endpoint of el (Part 81 §6.2.4.3.7: "If the
// ConnectionEndpoint related to ConfigurationData has IsPersistent set,
// SetStoredVariables (see 6.4.6.3) shall be called for all Variables
// indicated by Key and having the NonVolatile bit in the AccessLevelEx
// Attribute not set"). It reports whether the command goes on; when it
// does not, the ConfigurationDataResult of each Variable to store has the
// result SetStoredVariables gave it (Bad_ResourceUnavailable: the store did
// not commit, Table 52) or, when the outcome of the write is unknown,
// Bad_InternalError (library interpretation: Table 14 has no code for a
// failed SetStoredVariables; decision C3-D13, which the ConnectionManager
// reads as the outcome of the call).
// The values stay written (Table 21: "Any settings that have been applied
// will remain"), and so do stored values when a later command fails.
func (x *call) storeConfiguration(el *element) bool {
	c := x.c
	if c.pers == nil {
		return true
	}
	c.mu.Lock()
	persistent := el.ep.persistent
	c.mu.Unlock()
	if !persistent {
		return true
	}
	var nodes []*ua.NodeID
	var idx []int
	for i, p := range el.cfg.ConfigurationData {
		n := p.Key.Node
		if c.nonVolatile(n) {
			continue
		}
		idx = append(idx, i)
		if !slices.ContainsFunc(nodes, n.Equal) {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 {
		return true
	}
	res, sc := c.storeLocked(x.ctx, el.fe, nodes)
	if sc == ua.StatusOK {
		return true
	}
	for _, i := range idx {
		bad := ua.StatusBadInternalError
		if j := slices.IndexFunc(nodes, el.cfg.ConfigurationData[i].Key.Node.Equal); res != nil && res[j] != ua.StatusOK {
			bad = res[j]
		}
		el.res.ConfigurationDataResult[i] = bad
	}
	return false
}

// --- the start --------------------------------------------------------------

// applyStored applies the stored values to their configuration Variables
// (Part 81 §6.4.6.3: "after a power cycle"), as the server writes, before
// the endpoints are restored and before any client connects. A record is
// not applied, and stays in the store, when a namespace of it is not in the
// server, its Variable is not a configuration Variable of a
// FunctionalEntity, is NonVolatile (it keeps its own value, §5.4), or its
// value is not of the type of the Variable's or refused by
// ConnectionOptions.ApplyStoredValue; the log says why.
func (c *Connections) applyStored() {
	p := c.pers
	vars := map[string]bool{}
	for _, ac := range c.acs {
		for _, fe := range c.functionalEntities(ac) {
			c.below(c.childID(fe, "ConfigurationData"), vars)
		}
	}
	p.mu.Lock()
	recs := make([]*storedVar, 0, len(p.vars))
	for _, k := range sortedKeys(p.vars) {
		recs = append(recs, p.vars[k])
	}
	p.mu.Unlock()
	notApplied := map[string]StoredVariable{}
	for _, sv := range recs {
		if why := c.applyOne(sv, vars); why != "" {
			uri, _, _ := strings.Cut(qualified(sv.rec.Variable, sv.rec.Namespaces), "|")
			notApplied[sv.key] = StoredVariable{ID: sv.key, Variable: sv.rec.Variable, NamespaceURI: uri, Reason: why}
			c.log.Warn("uafx: a stored configuration Variable is not applied", "record", sv.key, "variable", sv.rec.Variable, "reason", why)
		}
	}
	p.mu.Lock()
	p.notApplied = notApplied
	p.mu.Unlock()
}

// applyOne applies the stored record sv and returns why it did not, ""
// when it did.
func (c *Connections) applyOne(sv *storedVar, vars map[string]bool) string {
	n := sv.rec.Variable
	switch {
	case !sv.mapped:
		return "a namespace of the record is not in the server"
	case !vars[n.String()]:
		return "the Variable is not a configuration Variable of a FunctionalEntity"
	case c.node(n) == nil:
		return "the Variable is not a node of the server"
	case c.nonVolatile(n):
		return "the Variable is NonVolatile"
	}
	// The node refuses a value of another type than its own
	// (Bad_TypeMismatch); a null value is the value that was stored.
	v := sv.rec.Value
	if apply := c.opts.ApplyStoredValue; apply != nil && c.node(n).ValueWriter() != nil {
		if sc := apply(n, v); sc != ua.StatusOK {
			return "ApplyStoredValue: " + sc.Error()
		}
		return ""
	}
	if err := c.node(n).SetAttribute(ua.AttributeIDValue, &ua.DataValue{EncodingMask: ua.DataValueValue, Value: v}); err != nil {
		return fmt.Sprintf("the stored value is a %T, the Variable has a %T: %v", val(v), val(c.value(n)), err)
	}
	modulechange.NotifyLater(c.srv, n)
	return ""
}

// StoredVariable is a stored configuration Variable the start did not apply.
type StoredVariable struct {
	// ID identifies the record for Connections.Discard.
	ID string
	// Variable is its NodeId, with the namespace index of the record when
	// the server does not have a namespace of the record, and NamespaceURI
	// the URI of its namespace.
	Variable     *ua.NodeID
	NamespaceURI string
	// Reason is why its value was not applied.
	Reason string
}

// StoredNotApplied returns the stored configuration Variables whose values
// the start did not apply (Part 81 §6.4.6.3), for example because the
// Variable is gone, and that were not stored again or cleared since. Their
// records stay: the namespace or Variable may be there at the next start.
// Discard removes one, which ClearStoredVariables cannot when the NodeId "is
// not a ConfigurationData Variable" any more (§6.4.6.4, Table 56).
func (c *Connections) StoredNotApplied() []StoredVariable {
	p := c.pers
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []StoredVariable
	for _, k := range sortedKeys(p.notApplied) {
		out = append(out, p.notApplied[k])
	}
	return out
}
