// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// PubSubConfigurationStore persists the PubSub configuration of a server:
// "The latest configuration shall be persisted by the OPC UA Server and
// shall be available after a restart of the OPC UA Server. PubSub
// components are not persisted, if the component has the optional
// NotPersisted property set with a value of true" (OPC 10000-14 §9.1.2).
// Package server/pubsubstore implements it on a directory.
//
// The server calls StorePubSubConfiguration in the PubSub transaction
// after each change, whatever makes it (the Methods of Part 14 §9.1.3,
// CloseAndUpdate, [Server.UpdatePubSubConfiguration],
// [PubSubConfigurationUpdate.Revert], [Server.ChangePubSubConfiguration]
// and [Server.PersistPubSubConfiguration]), and LoadPubSubConfiguration
// once, before the PubSub information model is built ([WithPubSubStore]).
type PubSubConfigurationStore interface {
	// LoadPubSubConfiguration returns the stored configuration with its
	// NodeIds in the namespaces of namespaces, the NamespaceArray of the
	// server, or nil when the store never held one: an empty configuration
	// that was stored is not nil, and is restored as it is. An error, a
	// NodeId in a namespace the server does not have included, fails the
	// restore: the server does not start with a configuration other than
	// the latest one. A store may return what it can load beside the error,
	// for the application; the server does not use it.
	//
	// The SecurityGroups and PubSubKeyPushTargets of a configuration are kept
	// by the stores of the Security Key Service (package pubsub/sksstore).
	LoadPubSubConfiguration(ctx context.Context, namespaces []string) (*ua.PubSubConfiguration2DataType, error)
	// StorePubSubConfiguration makes cfg, whose NodeIds are in the
	// namespaces of namespaces, the stored configuration, all or nothing.
	// It returns nil when cfg is durable. On an error the server does not
	// apply the change: it undoes it and fails it with
	// Bad_InternalError, or with Bad_ConfigurationError if the error wraps
	// that: the configuration could not be restored. After an error the store must hold the
	// configuration it held before, or refuse later writes until it does,
	// so that a restarted server never starts with a change it did not
	// apply. An error that wraps [ErrPubSubOutcomeUnknown] says that it may
	// hold cfg: the server then stores the configuration before again, until
	// that succeeds, and the WriterGroups of the change do not publish until it
	// did. That of a change the Security Key Service refused after it was
	// stored is stored again as well.
	// cfg leaves out the components with 0:NotPersisted TRUE and
	// those a [PubSubComponentOwner] keeps; the store does not keep it. It has
	// the PublishedDataSets, the Connections, Enabled, the
	// DefaultSecurityKeyServices, the ConfigurationProperties and the
	// ConfigurationVersion. The ConfigurationProperties and the
	// GroupProperties have properties of the server, with names that begin
	// with "go-opcua." in namespace 0, which a store keeps as the others.
	StorePubSubConfiguration(ctx context.Context, cfg *ua.PubSubConfiguration2DataType, namespaces []string) error
}

// WithPubSubStore persists the PubSub configuration of [WithPubSub] in st
// (OPC 10000-14 §9.1.2). Once st holds a configuration it is the
// configuration of the server: the server restores it before it builds
// the PubSub information model ([Server.BuildPubSubModel] or Start, or the
// first [Server.ChangePubSubConfiguration] before them), in place of the
// configuration given to WithPubSub, which is the configuration of a store
// that never held one only. A store that cannot be loaded, or a configuration
// that is not valid, fails the restore: BuildPubSubModel and Start return the
// error, the server does not start (fail closed) and does not write the store.
// Register the namespaces the configuration uses before.
//
// What the runtime publishes is stored before: Start stores the configuration
// given to WithPubSub in a store that never held one, and one that is not the
// stored one with a greater ConfigurationVersion. If that fails, Start returns the
// error and the server does not start; the next Start does it. An unchanged
// configuration is not written, and keeps its ConfigurationVersion and
// GroupVersions.
//
// Every change of the configuration made in the PubSub transaction is
// written in one call of st before the Method or function that made it
// returns; a write that fails undoes the change and fails it with
// Bad_InternalError, Bad_ConfigurationError for a NodeId the server has no
// namespace of. A change made on the runtime directly
// ([Server.PubSub]) is outside the transaction: it is written soon after,
// again and again if that fails, or by [Server.PersistPubSubConfiguration], and
// has a ConfigurationVersion when it is. So are those of SecurityGroups and push
// targets, which are not in the store and have a ConfigurationVersion that is.
//
// A restored WriterGroup, ReaderGroup or DataSetReader with a
// SecurityMode above None gates its SecurityGroup in the runtime
// ([pubsub.PubSub.GateSecurityGroup]): it neither secures nor accepts
// messages under a key that may have been in use before the restart
// (Part 14 §7.2.3, §7.2.4.4.3).
//
// It needs WithPubSub.
func WithPubSubStore(st PubSubConfigurationStore) Option {
	return func(c *serverConfig) error {
		if st == nil {
			return errors.New("server: WithPubSubStore: nil store")
		}
		c.pubsubStore = st
		return nil
	}
}

// PubSubComponentOwner is a part of the application that persists some
// PubSub components itself, or keeps them in memory on purpose: the
// [PubSubConfigurationStore] of the server leaves them out, with what is
// below them. The persistent ConnectionEndpoints of OPC UA FX (package
// uafx/fxserver) own the components their EstablishConnections calls
// created, so that each component has one store that restores it.
type PubSubComponentOwner interface {
	// OwnsPubSubComponent reports whether the owner keeps the component of
	// kind at path: the names from its PubSubConnection down (a
	// PublishedDataSet: its Name), in the configuration ch.After. It is
	// called in the PubSub transaction, after the PubSubConfigurationHook
	// accepted ch; it must not change the configuration.
	OwnsPubSubComponent(ch *PubSubChange, kind pubsub.ComponentKind, path []string) bool
}

type pubsubOwnerBox struct{ o PubSubComponentOwner }

// reconcileTo is reconcilePubSub for the restore of the store and the undo
// of a change it refused; the tests replace it to make it fail.
var reconcileTo = reconcilePubSub

// SetPubSubComponentOwner sets the owner of components the store of
// [WithPubSubStore] leaves out; nil removes it. One owner at a time: a
// second call replaces the first.
func (s *Server) SetPubSubComponentOwner(o PubSubComponentOwner) {
	s.ps.txn.hold()
	defer s.ps.txn.end()
	if o == nil {
		s.ps.owner.Store(nil)
		return
	}
	s.ps.owner.Store(&pubsubOwnerBox{o: o})
}

func (s *Server) pubsubOwner() PubSubComponentOwner {
	if b := s.ps.owner.Load(); b != nil {
		return b.o
	}
	return nil
}

// PersistPubSubConfiguration writes the PubSub configuration of the
// runtime to the store of [WithPubSubStore] now, in the PubSub
// transaction: for changes made on the runtime directly ([Server.PubSub]),
// and for components a [PubSubComponentOwner] no longer keeps. It restores
// the store first when that has not happened yet. It does nothing without
// a store, and returns ua.StatusBadNotSupported without PubSub. An error
// changes nothing in the runtime: the store follows it with the next
// write, which the server tries for what it has not shown a
// ConfigurationVersion of. A change in progress is waited for until ctx
// ends, with its error, and at most [WithStoreWait], with [ErrStoreBusy].
func (s *Server) PersistPubSubConfiguration(ctx context.Context) error {
	rt := s.PubSub()
	if rt == nil {
		return ua.StatusBadNotSupported
	}
	if s.cfg.pubsubStore == nil {
		return nil
	}
	if err := s.beginPubSub(ctx); err != nil {
		return err
	}
	defer s.ps.txn.end()
	if err := s.restorePubSubLocked(); err != nil {
		return err
	}
	defer s.beginPubSubChange()()
	broken := s.ps.broken
	s.ps.broken = false // it is the configuration then
	err := s.writePubSubLocked(ctx)
	if err != nil {
		s.ps.broken = broken
	}
	return err
}

// restorePubSub is restorePubSubLocked in the PubSub transaction.
func (s *Server) restorePubSub() error {
	if err := s.beginPubSub(context.Background()); err != nil {
		return err
	}
	defer s.ps.txn.end()
	return s.restorePubSubLocked()
}

// restorePubSubLocked brings the runtime to the configuration of the store
// once (WithPubSubStore). It fails, and is tried again by the next call,
// when the store cannot be loaded or its configuration cannot be applied;
// the runtime then keeps the configuration it had. The caller holds the
// PubSub transaction.
func (s *Server) restorePubSubLocked() error {
	st := s.cfg.pubsubStore
	if st == nil || s.ps.restored {
		return nil
	}
	rt := s.PubSub()
	s.pubsubNamespace() // the configuration may have names in it
	stored, err := st.LoadPubSubConfiguration(context.Background(), s.namespaceURIs())
	if err != nil {
		return fmt.Errorf("server: pubsub: load the configuration store: %w", err)
	}
	if stored != nil {
		cfg := &ua.PubSubConfigurationDataType{PublishedDataSets: stored.PublishedDataSets, Connections: stored.Connections, Enabled: stored.Enabled}
		// A WriterGroup whose layout is the stored one has the stored
		// GroupVersion: it is that of the last change of the layout, also
		// when the runtime has it from components added one by one (Part 14
		// §6.3.1.1.2).
		if err := pubsub.Validate(cfg); err != nil {
			return fmt.Errorf("server: pubsub: the stored configuration: %w", err)
		}
		top := (&pubsubTop{}).merge(stored)
		if err := checkKeyServiceUses(cfg, top.services); err != nil {
			return fmt.Errorf("server: pubsub: the stored configuration: %w", err)
		}
		state, err := decodePubSubState(stored.ConfigurationProperties)
		if err != nil {
			return fmt.Errorf("server: pubsub: the stored configuration: %w", err)
		}
		rt.RestoreGroupVersionMark(state.mark)
		rt.RestoreGroupVersions(cfg)
		versions := storedVersions(cfg)
		// Without what the store adds to the WriterGroups.
		cfg = mapWriterGroups(cfg, func(_ string, g *ua.WriterGroupDataType) *ua.WriterGroupDataType {
			if pubsub.StoredGroupLayout(g) == nil {
				return g
			}
			// The GroupVersion is not that of the layout in cfg.
			g = pubsub.WithGroupLayout(g, nil)
			g.MessageSettings = withGroupVersion(g.MessageSettings, 0)
			return g
		})
		// The WriterGroups publish when the runtime starts: a component owner
		// may restore the rest of their DataSetWriters before (publishRestored).
		c := rt.BeginChange()
		defer c.End(false)
		before := rt.Configuration()
		if err := s.withKeyServices(top, func() error { return reconcileTo(rt, cfg) }); err != nil {
			if rerr := reconcileTo(rt, before); rerr != nil {
				s.cfg.logger.Error("pubsub: restoring the configuration before the restore failed", "error", rerr)
			}
			return fmt.Errorf("server: pubsub: restore the stored configuration: %w", err)
		}
		gateRestored(rt, cfg)
		s.ps.top.Store(top)
		s.ps.version.Store(stored.ConfigurationVersion)
		s.ps.reserved = versions
		s.ps.initialized, s.ps.stored, s.ps.storedVersion = true, state, stored.ConfigurationVersion
	}
	s.ps.restored = true
	return nil
}

// gateRestored gates the SecurityGroup of every secured WriterGroup,
// ReaderGroup and DataSetReader of a restored configuration (Part 14
// §7.2.3, §7.2.4.4.3): the runtime then neither secures nor accepts
// messages under a key that may predate the restart.
func gateRestored(rt *pubsub.PubSub, cfg *ua.PubSubConfigurationDataType) {
	gate := func(mode ua.MessageSecurityMode, group string) {
		if mode > ua.MessageSecurityModeNone && group != "" {
			rt.GateSecurityGroup(group)
		}
	}
	for _, c := range cfg.Connections {
		for _, g := range c.WriterGroups {
			gate(g.SecurityMode, g.SecurityGroupID)
		}
		for _, g := range c.ReaderGroups {
			gate(g.SecurityMode, g.SecurityGroupID)
			for _, r := range g.DataSetReaders {
				gate(r.SecurityMode, r.SecurityGroupID)
			}
		}
	}
}

// storePubSubLocked writes what ch.After persists to the store. The error
// carries the StatusCode of the change: Bad_ConfigurationError when the
// configuration to persist is not valid or has NodeIds the server has no
// namespace of, Bad_InternalError when the store
// failed. The caller holds the PubSub transaction.
func (s *Server) storePubSubLocked(ch *PubSubChange) error {
	cfg, err := s.persistedConfig(ch)
	if err == nil {
		err = pubsub.Validate(cfg)
	}
	if err != nil {
		// A component may need one that is not persisted (an Action
		// WriterGroup without a PublishingInterval its writers): the
		// configuration a restart would bring back must be valid (library
		// interpretation).
		s.cfg.logger.Warn("pubsub: the configuration to persist is not valid without the components that are not persisted", "error", err)
		return fmt.Errorf("%w: server: pubsub: the configuration to persist: %w", ua.StatusBadConfigurationError, err)
	}
	out := &ua.PubSubConfiguration2DataType{PublishedDataSets: cfg.PublishedDataSets, Connections: cfg.Connections, Enabled: cfg.Enabled}
	top := s.pubsubTop()
	top.fill(out)
	// The version is that of the configuration, also of what is not persisted.
	// Before Start the store keeps the last one that was shown.
	now, version := pubsubStored{digest: s.ps.stored.digest}, s.ps.storedVersion
	if s.hasPubSubVersions() {
		now.digest, version = ch.digest, ch.version
	}
	now.mark = s.PubSub().GroupVersionMark()
	out.ConfigurationVersion = version
	out.ConfigurationProperties = append(slices.Clone(out.ConfigurationProperties), now.encode())
	if err := s.cfg.pubsubStore.StorePubSubConfiguration(ch.Context, out, s.namespaceURIs()); err != nil {
		s.cfg.logger.Warn("pubsub: storing the configuration failed", "error", err)
		if errors.Is(err, ua.StatusBadConfigurationError) {
			return fmt.Errorf("%w: server: pubsub: store the configuration: %w", ua.StatusBadConfigurationError, err)
		}
		return fmt.Errorf("%w: server: pubsub: store the configuration: %w", ua.StatusBadInternalError, err)
	}
	s.ps.initialized, s.ps.stored, s.ps.storedVersion = true, now, version
	return nil
}

// persistedConfig returns the part of ch.After that is persisted: without
// the components with 0:NotPersisted TRUE (Part 14 §6.2.2 Table 4, §9.1.2)
// and those the PubSubComponentOwner keeps, and without what is below
// them, which cannot be restored without them; a DataSetWriter of a
// PublishedDataSet that is not persisted is left out too. The components are
// shallow copies: the caller does not change them.
func (s *Server) persistedConfig(ch *PubSubChange) (*ua.PubSubConfigurationDataType, error) {
	o := s.pubsubOwner()
	skip := func(props []*ua.KeyValuePair, kind pubsub.ComponentKind, path ...string) bool {
		return notPersisted(props) || o != nil && o.OwnsPubSubComponent(ch, kind, path)
	}
	limit := uint32(pubsub.LastGroupVersion)
	if ch.undo || ch.Revert {
		limit = math.MaxUint32
	}
	in := ch.After
	out := &ua.PubSubConfigurationDataType{Enabled: in.Enabled}
	pds := map[string]bool{}
	for _, d := range in.PublishedDataSets {
		if skip(nil, pubsub.KindPublishedDataSet, d.Name) {
			continue
		}
		out.PublishedDataSets = append(out.PublishedDataSets, d)
		pds[d.Name] = true
	}
	for _, c := range in.Connections {
		if skip(c.ConnectionProperties, pubsub.KindConnection, c.Name) {
			continue
		}
		cc := *c
		cc.WriterGroups, cc.ReaderGroups = nil, nil
		for _, g := range c.WriterGroups {
			if skip(g.GroupProperties, pubsub.KindWriterGroup, c.Name, g.Name) {
				continue
			}
			var writers []*ua.DataSetWriterDataType
			for _, w := range g.DataSetWriters {
				if w.DataSetName != "" && !pds[w.DataSetName] || skip(w.DataSetWriterProperties, pubsub.KindDataSetWriter, c.Name, g.Name, w.Name) {
					continue
				}
				writers = append(writers, w)
			}
			gg, err := s.persistedGroup(c.Name, g, writers, limit)
			if err != nil {
				return nil, err
			}
			cc.WriterGroups = append(cc.WriterGroups, gg)
		}
		for _, g := range c.ReaderGroups {
			if skip(g.GroupProperties, pubsub.KindReaderGroup, c.Name, g.Name) {
				continue
			}
			gg := *g
			gg.DataSetReaders = nil
			for _, r := range g.DataSetReaders {
				if skip(r.DataSetReaderProperties, pubsub.KindDataSetReader, c.Name, g.Name, r.Name) {
					continue
				}
				gg.DataSetReaders = append(gg.DataSetReaders, r)
			}
			cc.ReaderGroups = append(cc.ReaderGroups, &gg)
		}
		out.Connections = append(out.Connections, &cc)
	}
	return out, nil
}

// notPersisted reports whether the configuration properties props have
// 0:NotPersisted TRUE: "Indicates if the component configuration is
// persisted. If this property is not present the default value is false
// and the component configuration is persisted" (Part 14 §6.2.2 Table 4).
// Its DataType is Boolean (§6.2.2); a value of another type is not TRUE.
func notPersisted(props []*ua.KeyValuePair) bool {
	for _, kv := range props {
		if kv != nil && kv.Key != nil && kv.Key.NamespaceIndex == 0 && kv.Key.Name == "NotPersisted" {
			if kv.Value == nil {
				return false
			}
			b, _ := kv.Value.Value().(bool)
			return b
		}
	}
	return false
}
