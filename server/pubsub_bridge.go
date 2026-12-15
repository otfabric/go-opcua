// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uamethod"
)

// The functions here let a Method of a companion specification configure
// PubSub as its caller would with the PubSubConfiguration object of Part 14
// §9.1.3.7: the EstablishConnections Method of OPC UA FX (OPC 10000-81
// §6.2.4.3.4, §6.2.4.3.9) reserves ids as ReserveIds does and applies a
// configuration as CloseAndUpdate does. They run with the session of the
// Method call in ctx and check what a call of ReserveIds or CloseAndUpdate
// by that session would: the AccessController (CheckCall) and the
// AccessRestrictions of that Method node, the PubSubAuthorizer, and for an
// update the TargetVariables of the readers (see [WithPubSubAuthorizer]).
// They share the reservations, limits and locks of the PubSubConfiguration
// object.

// PubSubIDReservation is what [Server.ReservePubSubIDs] reserved.
type PubSubIDReservation struct {
	// DefaultPublisherID is the default PublisherId of the server (Part 14
	// §6.2.7.1), see pubsub.PubSub.DefaultPublisherID for that of the JSON
	// message mapping.
	DefaultPublisherID *ua.Variant
	WriterGroupIDs     []uint16
	DataSetWriterIDs   []uint16
}

// PubSubConfigurationUpdate is the result of
// [Server.UpdatePubSubConfiguration]: the output arguments of
// CloseAndUpdate (Part 14 §9.1.3.7.6).
type PubSubConfigurationUpdate struct {
	ChangesApplied       bool
	ReferenceResults     []ua.StatusCode
	ConfigurationValues  []*ua.PubSubConfigurationValueDataType
	ConfigurationObjects []*ua.NodeID
	// Moved are the components the update replaced in place: the runtime
	// applies a changed element (ElementModify, or a changed parent) by
	// removing it and adding it again with the same Name, so it is the
	// same element under a new ComponentID and node. A component added
	// under the path of an element the update removed (ElementRemove) is a
	// new one and not listed. Computed in the PubSub transaction.
	Moved []PubSubComponentMove

	f             *configFile
	before, after *ua.PubSubConfigurationDataType
	// The top-level fields before and after, and the undo of the changes of
	// SecurityGroups and push targets (nil: none).
	topBefore, topAfter *pubsubTop
	sks                 *sksUpdate
	sksBefore           sksContent
	undoSKS             func() error
	created             map[pubsub.ComponentID]bool
}

// Created reports whether the update added the component id to the PubSub
// runtime: a PubSubConnection, WriterGroup, ReaderGroup, DataSetWriter,
// DataSetReader or PublishedDataSet its own reconciliation created, not one it found there
// (one an ElementMatch matched, or one that had the Name already). It is
// recorded as the update applies the configuration, from the ids the
// runtime returned, so a component another client adds meanwhile is never
// the update's. A component the update replaced because its parameters
// changed (ElementModify) counts as created.
func (u *PubSubConfigurationUpdate) Created(id pubsub.ComponentID) bool {
	return u != nil && u.created[id]
}

// ErrPubSubChanged reports that the PubSub configuration changed after an
// update, which Revert therefore does not undo.
var ErrPubSubChanged = errors.New("server: the PubSub configuration changed after the update")

// Revert restores the configuration the update replaced, provided the
// configuration is still the one the update applied: else it changes
// nothing and returns ErrPubSubChanged. It does nothing for an update that
// applied no changes. The ids the update used stay released. A SecurityGroup
// the update removed comes back with new keys
// (pubsub/security.KeyService.UpdateConfiguration).
//
// Revert is safe for concurrent use: calls run one after the other in the
// PubSub transaction, and those after the first that restored the
// configuration do nothing. A change in progress is waited for at most
// [WithStoreWait]: then it returns [ErrStoreBusy] and reverts nothing.
func (u *PubSubConfigurationUpdate) Revert() error {
	_, err := u.RevertMoves()
	return err
}

// RevertMoves is Revert that also returns the components the revert put
// back under a new ComponentID and node (the runtime reconciles by name:
// what the update changed or removed comes back as new components), as
// [PubSubConfigurationUpdate.Moved] does for the update. Computed in the
// PubSub transaction.
func (u *PubSubConfigurationUpdate) RevertMoves() ([]PubSubComponentMove, error) {
	if u == nil || !u.ChangesApplied || u.f == nil {
		return nil, nil
	}
	f := u.f
	if err := f.m.s.beginPubSub(context.Background()); err != nil {
		return nil, err
	}
	defer f.m.s.ps.txn.end()
	defer f.m.s.beginPubSubChange()()
	if u.before == nil {
		return nil, nil // reverted already
	}
	if !reflect.DeepEqual(f.m.rt.Configuration(), u.after) || f.m.s.pubsubTop() != u.topAfter {
		return nil, ErrPubSubChanged
	}
	if err := f.m.s.checkPubSubVersion(math.MaxUint32); err != nil {
		return nil, fmt.Errorf("server: revert the PubSub configuration: %w", err)
	}
	var commit func() error
	var sks *sksContent
	if u.undoSKS != nil {
		sks = &u.sksBefore
		commit = func() error {
			if err := f.m.s.commitSKS(u.sks, sks, u.undoSKS); err != nil {
				return fmt.Errorf("server: revert the SecurityGroups and push targets: %w", revertError(err))
			}
			return nil
		}
	}
	moved, err := f.restoreLocked(context.Background(), u.before, u.topBefore, sks, commit)
	if err != nil {
		// The components are those before, maybe in another order.
		if cur := f.m.rt.Configuration(); pubsubDigest(cur, u.topAfter, sksContent{}) == pubsubDigest(u.after, u.topAfter, sksContent{}) {
			u.after = cur
		}
		return nil, fmt.Errorf("server: revert the PubSub configuration: %w", err)
	}
	u.before, u.undoSKS = nil, nil
	f.modified.Store(time.Now().UnixNano())
	go f.changed()
	return moved, nil
}

// restoreLocked brings the configuration back to what it was before an
// update, as a change that is a Revert. commit, if not nil, brings back the
// SecurityGroups and push targets sks.
func (f *configFile) restoreLocked(ctx context.Context, before *ua.PubSubConfigurationDataType, top *pubsubTop, sks *sksContent, commit func() error) ([]PubSubComponentMove, error) {
	s := f.m.s
	after, ids := f.m.rt.Configuration(), s.componentsByPath()
	if err := s.withKeyServices(top, func() error { return reconcileTo(f.m.rt, before) }); err != nil {
		s.undoPubSub("that a Revert could not replace", after, s.pubsubTop())
		return nil, err
	}
	moved := movesBetween(ids, s.componentsByPath(), nil)
	return moved, s.topChanged(top, &PubSubChange{Context: ctx, Before: after, Revert: true, top: commit != nil, sks: sks, commit: commit}, ids)
}

// topChanged makes top the top-level fields and runs the hook and the store
// after the change ch (pubsubChanged) from the components ids. When either
// fails, the top-level fields are those before too.
func (s *Server) topChanged(top *pubsubTop, ch *PubSubChange, ids map[string]componentAt) error {
	before := s.pubsubTop()
	ch.top, ch.topBefore = ch.top || top != before, before
	s.ps.top.Store(top)
	h := s.pubsubHook()
	ch.ids = s.restorerOnly(h, ids)
	err := s.pubsubChanged(h, ch)
	if err != nil {
		s.ps.top.Store(before)
	}
	return err
}

// ChangePubSubConfiguration calls fn with the PubSub runtime of the server
// inside the transaction that CloseAndUpdate, UpdatePubSubConfiguration,
// PubSubConfigurationUpdate.Revert and the PubSub Methods that change the
// configuration (AddConnection, AddWriterGroup, RemoveGroup, Enable and the
// others of Part 14 §9.1.3) hold, and returns its error. Changes made
// through it are never lost to a CloseAndUpdate that read the
// configuration before them, nor resurrected by one. fn must not call
// those functions or Methods itself. A server without PubSub ([WithPubSub])
// returns ua.StatusBadNotSupported without calling fn. A change in progress,
// writing the [PubSubConfigurationStore] or in its hook, is waited for at
// most [WithStoreWait]: then it returns [ErrStoreBusy] without calling fn.
func (s *Server) ChangePubSubConfiguration(fn func(rt *pubsub.PubSub) error) error {
	return s.ChangePubSubConfigurationThen(fn, nil)
}

// ChangePubSubConfigurationThen is [Server.ChangePubSubConfiguration] with
// then, which it calls with the runtime and the result in the same
// transaction once the change is complete: after the
// [PubSubConfigurationHook], and, when the hook refused the change, after
// the runtime was reconciled back to the configuration before it. then
// sees the runtime as the change left it, before any other change of the
// configuration; it is not called when fn is not (no PubSub, or
// [ErrStoreBusy] after [WithStoreWait]). Like fn, it
// must not call the functions and Methods that change the configuration.
func (s *Server) ChangePubSubConfigurationThen(fn func(rt *pubsub.PubSub) error, then func(rt *pubsub.PubSub, err error)) error {
	return s.changePubSub(fn, then, false)
}

func (s *Server) changePubSub(fn func(rt *pubsub.PubSub) error, then func(rt *pubsub.PubSub, err error), undo bool) error {
	rt := s.PubSub()
	if rt == nil {
		return ua.StatusBadNotSupported
	}
	if err := s.beginPubSub(context.Background()); err != nil {
		return err // then is not called: nothing was changed
	}
	defer s.ps.txn.end()
	err := s.changeLocked(rt, fn, undo)
	if then != nil {
		then(rt, err)
	}
	return err
}

// changeLocked is ChangePubSubConfiguration in the PubSub transaction, with undo
// UndoPubSubConfiguration.
func (s *Server) changeLocked(rt *pubsub.PubSub, fn func(rt *pubsub.PubSub) error, undo bool) error {
	if err := s.restorePubSubLocked(); err != nil {
		return err
	}
	limit := uint32(lastPubSubVersion)
	if undo {
		limit = math.MaxUint32
	}
	if err := s.checkPubSubVersion(limit); err != nil {
		return err
	}
	defer s.beginPubSubChange()()
	h := s.pubsubHook()
	before, ids := rt.Configuration(), s.restorerSnapshot(h)
	ferr := runPubSubChange(rt, fn, undo)
	// What fn changed before it failed is the hook's to see too.
	err := s.pubsubChanged(h, &PubSubChange{Context: context.Background(), Before: before, ids: ids, undo: undo})
	if ferr != nil && err != nil {
		return errors.Join(ferr, err)
	}
	return cmp.Or(ferr, err)
}

// runPubSubChange runs fn, as an undo with the GroupVersions that are kept for
// it.
func runPubSubChange(rt *pubsub.PubSub, fn func(rt *pubsub.PubSub) error, undo bool) error {
	if undo {
		defer rt.BeginUndo().End(true)
	}
	return fn(rt)
}

// PubSubConfigurationHook follows the changes of the PubSub configuration of
// a server, whatever makes them: CloseAndUpdate and the other Methods of
// Part 14 §9.1.3, [Server.UpdatePubSubConfiguration],
// [PubSubConfigurationUpdate.Revert] and [Server.ChangePubSubConfiguration].
// A companion specification that keeps durable records of components (the
// persistent ConnectionEndpoints of OPC UA FX, OPC 10000-81 §6.6.2) uses it
// to keep them in line with the configuration in the same transaction
// (Part 14 §9.1.2).
type PubSubConfigurationHook interface {
	// PubSubConfigurationChanged is called in the PubSub transaction after
	// a change was applied to the runtime, before the Method or function
	// that made it returns. An error undoes the change (the runtime is
	// reconciled back to ch.Before, by name: a component the change
	// removed or changed comes back under a new ComponentID and node) and
	// fails it with the error's ua.StatusCode, or Bad_InternalError. It
	// must not change the PubSub configuration itself.
	PubSubConfigurationChanged(ch *PubSubChange) error
	// HeldPubSubIDs returns WriterGroupIds and DataSetWriterIds that
	// ReserveIds does not hand out and CloseAndUpdate does not assign to
	// new components, and refuse, which makes ReserveIds fail with
	// Bad_ResourceUnavailable. It is called in the PubSub transaction.
	HeldPubSubIDs() (writerGroups, dataSetWriters []uint16, refuse bool)
}

// PubSubChange is a change of the PubSub configuration a
// [PubSubConfigurationHook] sees.
type PubSubChange struct {
	// Context is the context of the Method call or of the
	// [Server.UpdatePubSubConfiguration] call that made the change;
	// context.Background() for [Server.ChangePubSubConfiguration] and
	// [PubSubConfigurationUpdate.Revert].
	Context context.Context
	// Before and After are the configuration before and after the change.
	Before, After *ua.PubSubConfigurationDataType
	// Revert: the change is [PubSubConfigurationUpdate.Revert] undoing an
	// update.
	Revert bool
	// Moved are the components a CloseAndUpdate or
	// [Server.UpdatePubSubConfiguration] replaced in place, as
	// [PubSubConfigurationUpdate.Moved]; nil for the other changes.
	Moved []PubSubComponentMove

	// top: the top-level fields, SecurityGroups or push targets changed too,
	// which the hook does not see.
	top bool
	// topBefore are the top-level fields before, nil when they did not change.
	topBefore *pubsubTop
	// applied: the change is a CloseAndUpdate, which updates the
	// ConfigurationVersion also when it changed nothing.
	applied bool
	// undo: the change is of UndoPubSubConfiguration.
	undo bool
	// version is the ConfigurationVersion the change gives the configuration.
	version uint32
	// digest identifies the configuration after, with the SecurityGroups and push
	// targets that commit makes those of the server, sks if it does.
	digest [sha256.Size]byte
	sks    *sksContent
	// commit makes the rest of the change after it was stored, all or nothing:
	// an error undoes the change.
	commit func() error
	// owe takes what Unsettled is called with.
	owe func(settled func() bool)
	// ids are the components before the change by path, for a
	// PubSubConfigurationRestorer; nil for another hook.
	ids map[string]componentAt
}

// PubSubConfigurationRestorer is a [PubSubConfigurationHook] that follows
// the components a refused change brings back. The runtime is reconciled
// back to the configuration before the change by name, so a component the
// change removed or changed comes back under a new ComponentID and node:
// PubSubConfigurationRestored is called with those moves, in the PubSub
// transaction, after the runtime was reconciled back and before anything
// else changes the configuration. It must not change the configuration.
type PubSubConfigurationRestorer interface {
	PubSubConfigurationHook
	PubSubConfigurationRestored(ch *PubSubChange, moved []PubSubComponentMove)
}

// PubSubComponentMove is a component a refused change brought back under a
// new ComponentID and node: the same kind and path of names (its
// PubSubConnection, group and own Name; a PublishedDataSet's Name).
type PubSubComponentMove struct {
	From, To         pubsub.ComponentID
	FromNode, ToNode *ua.NodeID // nil when the component has no node
}

// componentAt is a component of the runtime at a path.
type componentAt struct {
	id    pubsub.ComponentID
	node  *ua.NodeID
	kind  pubsub.ComponentKind
	names []string // from the PubSubConnection (or the PublishedDataSet) down
}

// restorerSnapshot returns the components of the runtime by path when h is
// a PubSubConfigurationRestorer, else nil.
func (s *Server) restorerSnapshot(h PubSubConfigurationHook) map[string]componentAt {
	if _, ok := h.(PubSubConfigurationRestorer); !ok {
		return nil
	}
	return s.componentsByPath()
}

// restorerOnly returns ids when h is a PubSubConfigurationRestorer, else nil.
func (s *Server) restorerOnly(h PubSubConfigurationHook, ids map[string]componentAt) map[string]componentAt {
	if _, ok := h.(PubSubConfigurationRestorer); !ok {
		return nil
	}
	return ids
}

// componentPathKey is the key of componentsByPath for a kind and the names
// from the PubSubConnection (or the PublishedDataSet) down, whatever is in them.
func componentPathKey(kind pubsub.ComponentKind, names []string) string {
	return fmt.Sprintf("%v%q", kind, names)
}

// movesBetween returns the components at the same path in before and after
// under another ComponentID, but those at or under a path of removed.
func movesBetween(before, after map[string]componentAt, removed []configPath) []PubSubComponentMove {
	var out []PubSubComponentMove
	for key, cur := range after {
		old, ok := before[key]
		if !ok || old.id == cur.id || underRemoved(cur, removed) {
			continue
		}
		out = append(out, PubSubComponentMove{From: old.id, To: cur.id, FromNode: old.node, ToNode: cur.node})
	}
	slices.SortFunc(out, func(a, b PubSubComponentMove) int { return cmp.Compare(a.From, b.From) })
	return out
}

// underRemoved reports whether the component c is at a removed path or, for
// a removed PubSubConnection or group, below one.
func underRemoved(c componentAt, removed []configPath) bool {
	for _, r := range removed {
		switch {
		case r.kind == pubsub.KindPublishedDataSet || c.kind == pubsub.KindPublishedDataSet:
			if r.kind == c.kind && slices.Equal(r.names, c.names) {
				return true
			}
		case len(c.names) >= len(r.names) && slices.Equal(c.names[:len(r.names)], r.names):
			return true
		}
	}
	return false
}

// componentsByPath returns the components of the runtime by kind and path
// of names.
func (s *Server) componentsByPath() map[string]componentAt {
	rt := s.PubSub()
	comps := rt.Components()
	byID := make(map[pubsub.ComponentID]pubsub.ComponentInfo, len(comps))
	for _, ci := range comps {
		byID[ci.ID] = ci
	}
	out := make(map[string]componentAt, len(comps))
	for _, ci := range comps {
		var names []string
		for x, ok := ci, true; ok && x.ID != pubsub.Root; x, ok = byID[x.Parent] {
			names = append([]string{x.Name}, names...)
		}
		n, _ := s.PubSubNodeID(ci.ID)
		out[componentPathKey(ci.Kind, names)] = componentAt{id: ci.ID, node: n, kind: ci.Kind, names: names}
	}
	return out
}

type pubsubHookBox struct{ h PubSubConfigurationHook }

// SetPubSubConfigurationHook sets the hook that follows the changes of the
// PubSub configuration; nil removes it. One hook at a time: a second call
// replaces the first.
func (s *Server) SetPubSubConfigurationHook(h PubSubConfigurationHook) {
	s.ps.txn.hold()
	defer s.ps.txn.end()
	if h == nil {
		s.ps.hook.Store(nil)
		return
	}
	s.ps.hook.Store(&pubsubHookBox{h: h})
}

func (s *Server) pubsubHook() PubSubConfigurationHook {
	if b := s.ps.hook.Load(); b != nil {
		return b.h
	}
	return nil
}

// pubsubChanged runs the hook h, when not nil, and then the store of
// WithPubSubStore after the change ch, whose After it sets, in the PubSub
// transaction; when either fails, the runtime goes back to ch.Before. Else
// the configuration has a new ConfigurationVersion. Nothing changed: no call.
func (s *Server) pubsubChanged(h PubSubConfigurationHook, ch *PubSubChange) error {
	ch.After = s.PubSub().Configuration()
	if reflect.DeepEqual(ch.Before, ch.After) {
		if !ch.top && !ch.applied {
			return nil
		}
		h = nil
	}
	if ch.version = s.ps.version.Load(); s.hasPubSubVersions() {
		ch.version = nextPubSubVersion(ch.version) // there is one (checkPubSubVersion)
	}
	ch.digest = s.pubsubDigest(ch.After, ch.sks)
	err := s.acceptChangeLocked(h, ch)
	if err == nil {
		s.setPubSubVersion(ch.version, ch.digest)
		s.releasePubSubIDs(ch.After.Connections)
		s.ps.unsettled, s.ps.unnoted, s.ps.broken = false, false, false
	}
	return err
}

// releasePubSubIDs ends the reservations of the ids of conns.
func (s *Server) releasePubSubIDs(conns []*ua.PubSubConnectionDataType) {
	s.ps.mu.Lock()
	m := s.ps.model
	s.ps.mu.Unlock()
	if m != nil && m.file != nil {
		m.file.releaseUsed(conns)
	}
}

// acceptChangeLocked is pubsubChanged for a configuration that changed.
func (s *Server) acceptChangeLocked(h PubSubConfigurationHook, ch *PubSubChange) error {
	if h == nil {
		return s.storeChangeLocked(nil, ch)
	}
	ch.owe = s.owePubSub
	err := h.PubSubConfigurationChanged(ch)
	if err == nil {
		return s.storeChangeLocked(h, ch)
	}
	s.undoChangeLocked("the hook refused", h, ch)
	var sc ua.StatusCode
	if !errors.As(err, &sc) {
		err = fmt.Errorf("%w: %w", ua.StatusBadInternalError, err)
	}
	return err
}

// topBefore are the top-level fields before the change ch.
func (s *Server) topBefore(ch *PubSubChange) *pubsubTop {
	if ch.topBefore != nil {
		return ch.topBefore
	}
	return s.pubsubTop()
}

// undoChangeLocked brings the runtime back to the configuration before the
// change ch, which the hook h did not accept.
func (s *Server) undoChangeLocked(what string, h PubSubConfigurationHook, ch *PubSubChange) {
	s.undoPubSub("before a change "+what, ch.Before, s.topBefore(ch))
	if r, ok := h.(PubSubConfigurationRestorer); ok && ch.ids != nil {
		if moved := movesBetween(ch.ids, s.componentsByPath(), nil); len(moved) > 0 {
			r.PubSubConfigurationRestored(ch, moved)
		}
	}
}

// storeChangeLocked writes the change ch, which the hook h (nil: none)
// accepted, to the store of WithPubSubStore and commits it. When either fails the
// runtime goes back to ch.Before and h sees that as a change of its own: a
// Revert from ch.After, with the components the undo brought back under a
// new ComponentID in Moved, so that it follows the runtime, as it does
// for PubSubConfigurationUpdate.Revert. The store then has the configuration
// before with the ConfigurationVersion before, which is still the one that is
// shown: no one saw the change. The error carries the StatusCode of the change
// (storePubSubLocked).
func (s *Server) storeChangeLocked(h PubSubConfigurationHook, ch *PubSubChange) error {
	var err error
	if s.cfg.pubsubStore != nil {
		err = s.storePubSubLocked(ch)
	}
	ahead := s.cfg.pubsubStore != nil && err == nil // if the change is undone
	if err == nil && ch.commit != nil {
		err = ch.commit()
	}
	if err == nil {
		return nil
	}
	rt := s.PubSub()
	var ids map[string]componentAt
	if h != nil {
		ids = s.componentsByPath()
	}
	s.undoPubSub("before a change that was not stored or committed", ch.Before, s.topBefore(ch))
	if ch.topBefore != nil {
		s.ps.top.Store(ch.topBefore)
	}
	if h != nil {
		undo := &PubSubChange{Context: ch.Context, Before: ch.After, After: rt.Configuration(), Revert: true, owe: s.owePubSub,
			Moved: movesBetween(ids, s.componentsByPath(), nil)}
		if herr := h.PubSubConfigurationChanged(undo); herr != nil {
			s.cfg.logger.Error("pubsub: the hook refused the undo of a change that was not stored or committed", "error", herr)
		}
	}
	if ahead || errors.Is(err, ErrPubSubOutcomeUnknown) {
		s.ps.unsettled = true
		s.settlePubSubLocked(ch.Context)
	}
	return err
}

// heldPubSubIDs adds the ids the hook holds to groups and writers.
func (s *Server) heldPubSubIDs(groups, writers map[uint16]bool) (refuse bool) {
	h := s.pubsubHook()
	if h == nil {
		return false
	}
	g, w, refuse := h.HeldPubSubIDs()
	for _, x := range g {
		groups[x] = true
	}
	for _, x := range w {
		writers[x] = true
	}
	return refuse
}

// ReservePubSubIDs reserves WriterGroupIds and DataSetWriterIds for the
// session of the Method call in ctx, as the ReserveIds Method of
// PublishSubscribe.PubSubConfiguration (Part 14 §9.1.3.7.5) does. The
// transport profile does not matter for them: the server has one id space.
//
// It returns Bad_NotSupported when the server has no PubSub information
// model ([WithPubSub]) and Bad_SessionIDInvalid without a session.
func (s *Server) ReservePubSubIDs(ctx context.Context, writerGroups, dataSetWriters uint16) (*PubSubIDReservation, ua.StatusCode) {
	f, done, sc := s.pubsubBridge(ctx, id.PublishSubscribePubSubConfigurationReserveIDs, "ReserveIds")
	defer done()
	if sc != ua.StatusOK {
		return nil, sc
	}
	return f.reserve(ctx, "", writerGroups, dataSetWriters)
}

// UpdatePubSubConfiguration applies cfg to the PubSub configuration of the
// server for the session of the Method call in ctx, as the CloseAndUpdate
// Method of PublishSubscribe.PubSubConfiguration (Part 14 §9.1.3.7.6) does
// with a file holding cfg: requireCompleteUpdate and refs have the meaning
// of its arguments of the same name. The SecurityKeyServices of cfg are not
// checked as those of a file are.
//
// It returns Bad_NotSupported when the server has no PubSub information
// model ([WithPubSub]), Bad_NothingToDo without refs, and Bad_TypeMismatch
// without cfg. It waits for a change in progress until ctx ends
// (Bad_Timeout) and at most [WithStoreWait] (Bad_ServerTooBusy); nothing is
// changed then.
func (s *Server) UpdatePubSubConfiguration(ctx context.Context, cfg *ua.PubSubConfiguration2DataType, requireCompleteUpdate bool, refs []*ua.PubSubConfigurationRefDataType) (*PubSubConfigurationUpdate, ua.StatusCode) {
	f, done, sc := s.pubsubBridge(ctx, id.PublishSubscribePubSubConfigurationCloseAndUpdate, "CloseAndUpdate")
	defer done()
	if sc != ua.StatusOK {
		return nil, sc
	}
	if cfg == nil {
		return nil, ua.StatusBadTypeMismatch
	}
	if len(refs) == 0 {
		return nil, ua.StatusBadNothingToDo
	}
	if sc := f.m.s.beginPubSubCall(ctx); sc != ua.StatusOK {
		return nil, sc
	}
	defer f.m.s.ps.txn.end()
	return f.applyLocked(ctx, cfg, requireCompleteUpdate, refs, false)
}

// pubsubBridge returns the PubSubConfiguration object after the checks a
// call of its Method method (BrowseName name) by the caller of ctx passes. done
// tells the OperationGuards that the call is over.
func (s *Server) pubsubBridge(ctx context.Context, method uint32, name string) (f *configFile, done func(), sc ua.StatusCode) {
	s.ps.mu.Lock()
	m := s.ps.model
	s.ps.mu.Unlock()
	if m == nil || m.file == nil {
		return nil, noDone, ua.StatusBadNotSupported
	}
	f = m.file
	done, sc = m.mayConfigure(ctx, ua.NewNumericNodeID(0, id.PublishSubscribePubSubConfiguration), method, name)
	if sc != ua.StatusOK {
		return nil, noDone, sc
	}
	return f, done, ua.StatusOK
}

// mayConfigure makes the checks that a call of the Method method (BrowseName
// name) of the Object oid by the caller of ctx passes. done tells the
// OperationGuards that the call is over.
func (m *pubsubModel) mayConfigure(ctx context.Context, oid *ua.NodeID, method uint32, name string) (done func(), sc ua.StatusCode) {
	caller, ok := callerOf(ctx)
	if !ok || caller.SessionID == nil {
		return noDone, ua.StatusBadSessionIDInvalid
	}
	sess, _ := m.callerSession(ctx)
	if sess == nil {
		return noDone, ua.StatusBadSessionIDInvalid
	}
	mid := ua.NewNumericNodeID(0, method)
	if sc := m.s.mayCall(ctx, sess, oid, mid); sc != ua.StatusOK {
		return noDone, sc
	}
	sc, done = m.s.guardCall(ctx, sess, oid, mid)
	if sc != ua.StatusOK {
		return noDone, sc
	}
	if a := m.s.cfg.pubsubAuth; a != nil {
		if sc := authorizedBy(ctx, name, decided(a(ctx, caller.clone(), name))); sc != ua.StatusOK {
			done()
			return noDone, sc
		}
	}
	return done, ua.StatusOK
}

// CheckPubSubEnable makes, for the caller of the Method call in ctx, the checks
// of a call of the Enable Method of the Status Object of the component comp
// (OPC 10000-14 §9.1.10): the AccessController, the RolePermissions and
// AccessRestrictions, the Guards and the [PubSubAuthorizer]. It lets a Method
// of a companion specification that enables components, such as
// EstablishConnections (OPC 10000-81 §6.2.4.3.10), do so with the rights of its
// caller.
//
// It returns Good or the status of the refused call: Bad_SessionIDInvalid
// outside a Method call with a session, Bad_NodeIDUnknown for a component
// without a node.
func (s *Server) CheckPubSubEnable(ctx context.Context, comp pubsub.ComponentID) ua.StatusCode {
	return s.checkPubSub(ctx, comp, func(c *psComp) (*Node, *uamethod.Method) { return c.status, uamethod.PubSubStatusTypeEnable })
}

// CheckPubSubDisable is [Server.CheckPubSubEnable] for the Disable Method of the Status
// Object of the component comp (OPC 10000-14 §9.1.10.3), for a Method that disables
// components, such as CloseConnections (OPC 10000-81 §6.2.5).
func (s *Server) CheckPubSubDisable(ctx context.Context, comp pubsub.ComponentID) ua.StatusCode {
	return s.checkPubSub(ctx, comp, func(c *psComp) (*Node, *uamethod.Method) { return c.status, uamethod.PubSubStatusTypeDisable })
}

// CheckPubSubRemove is [Server.CheckPubSubEnable] for the Method that removes the
// component comp: RemoveConnection, RemoveGroup, RemoveDataSetWriter,
// RemoveDataSetReader or RemovePublishedDataSet (OPC 10000-14 §9.1.3.5, §9.1.5.5,
// §9.1.6.5, §9.1.6.11, §9.1.4.5.6), of the Object that has the component.
func (s *Server) CheckPubSubRemove(ctx context.Context, comp pubsub.ComponentID) ua.StatusCode {
	return s.checkPubSub(ctx, comp, func(c *psComp) (*Node, *uamethod.Method) {
		switch c.kind {
		case pubsub.KindConnection:
			return c.parent, uamethod.PublishSubscribeTypeRemoveConnection
		case pubsub.KindWriterGroup, pubsub.KindReaderGroup:
			return c.parent, uamethod.PubSubConnectionTypeRemoveGroup
		case pubsub.KindDataSetWriter:
			return c.parent, uamethod.WriterGroupTypeRemoveDataSetWriter
		case pubsub.KindDataSetReader:
			return c.parent, uamethod.ReaderGroupTypeRemoveDataSetReader
		default:
			return c.parent, uamethod.DataSetFolderTypeRemovePublishedDataSet
		}
	})
}

// checkPubSub makes, for the caller of ctx, the checks of a call of the Method of
// comp that find returns with its Object.
func (s *Server) checkPubSub(ctx context.Context, comp pubsub.ComponentID, find func(*psComp) (*Node, *uamethod.Method)) ua.StatusCode {
	s.ps.mu.Lock()
	m := s.ps.model
	var obj *Node
	var x *uamethod.Method
	if m != nil {
		if c := m.comps[comp]; c != nil {
			obj, x = find(c)
		}
	}
	s.ps.mu.Unlock()
	if m == nil {
		return ua.StatusBadNotSupported
	}
	if obj == nil {
		return ua.StatusBadNodeIDUnknown
	}
	method := x.ID
	if x == uamethod.PublishSubscribeTypeRemoveConnection {
		method = id.PublishSubscribeRemoveConnection // the Object has a Method of its own
	}
	done, sc := m.mayConfigure(ctx, obj.ID(), method, x.Name)
	done()
	return sc
}
