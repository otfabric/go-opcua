// SPDX-License-Identifier: MIT

// Package pubsubstore persists the PubSub configuration of a server: "The
// latest configuration shall be persisted by the OPC UA Server and shall be
// available after a restart of the OPC UA Server. PubSub components are
// not persisted, if the component has the optional NotPersisted property
// set with a value of true" (OPC 10000-14 §9.1.2). A [Store] is the
// server.PubSubConfigurationStore of server.WithPubSubStore: the server
// writes each change of its PubSub configuration in one atomic write,
// whatever makes it (the configuration Methods of Part 14 §9.1.3, the
// CloseAndUpdate Method of the PubSubConfiguration file, §9.1.3.7.6, and the
// Go API of package server), and restores what it wrote when it starts
// again.
//
// It is built on package uafx/fxstore, the persistence of the library, as
// package server/pushstore is: a Store is one [fxstore.Domain] (namespace
// "pubsub") on an [fxstore.Store] backend, by default an
// [fxstore.FileStore] in a directory of its own ([OpenDir]). Each write is
// one Domain.Apply with the next revision. A write with an unknown outcome
// fences the store: later writes are refused until Settle has found what
// the backend holds and, where the write landed although the server did
// not apply it, has written the configuration the server has back. A
// server therefore never restarts with a change it did not apply, nor with
// a part of one.
//
// The records, by key in the namespace:
//
//	root          the Enabled of PublishSubscribe and the Names of the
//	              PublishedDataSets and PubSubConnections in their
//	              order: a format byte (1), an Enabled byte (0 or 1)
//	              and two lists of strings, each a count and the
//	              strings, every count and length an unsigned varint of
//	              encoding/binary.
//	pds/<h>       a PublishedDataSetDataType,
//	conn/<h>      a PubSubConnectionDataType with its groups, writers
//	              and readers: a format byte (1), the NamespaceArray the
//	              NodeIds and QualifiedNames of the record are in (a list
//	              of strings as in root) and the structure in the OPC UA
//	              Binary encoding (Part 6 §5.2).
//	top           the DefaultSecurityKeyServices,
//	              ConfigurationProperties and ConfigurationVersion, where
//	              there are any: a PubSubConfiguration2DataType without
//	              other fields, written as conn/<h> is.
//
// <h> is the first 16 bytes of the SHA-256 of the Name, in hexadecimal.
// The NodeIds and QualifiedNames of a record are mapped to the
// NamespaceArray of the server when it is loaded; one in a namespace the
// server does not have fails the load (ErrNamespace), which names every
// PublishedDataSet and PubSubConnection with one and returns the others. A
// NodeId with an index beyond the NamespaceArray is not stored. A QualifiedName
// with an index beyond the NamespaceArray of the record names no namespace and is
// left. A DataSetMetaDataType with namespaces of its own is left too: they
// are what its NodeIds and QualifiedNames are in (Part 5 §12.31, Part 14
// §6.2.3.2.2). An ExtensionObject the library has no Go type
// for is stored with its body as it is; its TypeId is mapped, the NodeIds
// in its body cannot be. What the server leaves out is not stored: the
// components with 0:NotPersisted TRUE (Part 14 §6.2.2 Table 4) and those a
// server.PubSubComponentOwner keeps, with what is below them.
//
// The records hold the configuration as the server has it, its
// ConnectionProperties, GroupProperties and the other configuration
// properties included, which may hold secrets (Part 14 §6.2.2). A
// FileStore creates its directory 0700 and its files 0600, and refuses a
// directory the group or others may write. An application that needs
// encryption at rest wraps the fxstore.Store it passes to Open.
package pubsubstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// Namespace is the namespace of the records in the backend.
const Namespace = "pubsub"

// Schema is the version of the records this package writes.
const Schema = 1

// Options configure Open and OpenDir.
type Options struct {
	// Owner identifies the server, its ApplicationUri: a store another
	// owner wrote is refused (fxstore.ErrForeignOwner).
	Owner string
	// Limits bound the records (zero: the defaults of fxstore, 4 MiB per
	// record). A PubSubConnection or PublishedDataSet larger than MaxValue
	// cannot be stored.
	Limits fxstore.Limits
}

// Store is the store of the PubSub configuration of one server. It
// implements server.PubSubConfigurationStore. It is safe for concurrent
// use; its writes are serialized.
type Store struct {
	d       *fxstore.Domain
	backend fxstore.Store
	own     bool // Close closes backend

	mu sync.Mutex
	// restore, when not nil, is the state the store must hold again: that
	// before a write with an unknown outcome, which the server did not
	// apply.
	restore map[string][]byte
	closed  bool
}

var _ server.PubSubConfigurationStore = (*Store)(nil)

// ErrClosed is returned by a closed Store.
var ErrClosed = errors.New("pubsubstore: closed")

// Open opens the store on the backend s, which holds nothing else: the
// namespace "pubsub" must be the only one in it. It fails when s cannot be
// loaded, belongs to another owner, was written by a newer version, or
// holds records that do not decode (fxstore.ErrCorrupt). A configuration
// that pubsub.Validate refuses can be opened, loaded, corrected and stored;
// the server that restores it fails. Close does not close s.
func Open(ctx context.Context, s fxstore.Store, o Options) (*Store, error) {
	d, err := fxstore.OpenDomain(ctx, s, fxstore.DomainOptions{Namespace: Namespace, Owner: o.Owner, Schema: Schema, Limits: o.Limits})
	if err != nil {
		return nil, fmt.Errorf("pubsubstore: %w", err)
	}
	if _, err := decodeState(d.State()); err != nil {
		return nil, err
	}
	return &Store{d: d, backend: s}, nil
}

// OpenDir opens the store in the directory dir with an fxstore.FileStore,
// creating it if missing. The directory belongs to the store: it holds the
// lock file and the data file of the FileStore and nothing else. Close
// closes the FileStore.
func OpenDir(ctx context.Context, dir string, o Options) (*Store, error) {
	fs, err := fxstore.OpenFile(dir, o.Limits)
	if err != nil {
		return nil, fmt.Errorf("pubsubstore: %w", err)
	}
	st, err := Open(ctx, fs, o)
	if err != nil {
		_ = fs.Close()
		return nil, err
	}
	st.own = true
	return st, nil
}

// Close closes the store, and the backend of OpenDir. Writes after Close
// fail with ErrClosed.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	if s.own { // closed with no lock held: the writes see closed
		return s.backend.Close()
	}
	return nil
}

// Status returns the state of the domain of the store: its revision and
// whether it is fenced.
func (s *Store) Status() fxstore.DomainStatus { return s.d.Status() }

// Settle resolves a write with an unknown outcome: it establishes what the
// backend holds (fxstore.Domain.Settle) and, when the write landed, writes
// the configuration before it back. It returns true when the store accepts
// writes again. Every write settles first, so an application may leave
// Settle to the next change of the configuration or run it with a backoff.
func (s *Store) Settle(ctx context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, ErrClosed
	}
	if err := s.settleLocked(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) settleLocked(ctx context.Context) error {
	if s.d.Status().Fenced {
		if ok, err := s.d.Settle(ctx); !ok {
			return fmt.Errorf("pubsubstore: settle: %w", err)
		}
	}
	if s.restore == nil {
		return nil
	}
	if b := diff(s.d.State(), s.restore); !b.Empty() {
		if _, err := s.d.Apply(ctx, b); err != nil {
			return fmt.Errorf("pubsubstore: settle: write the configuration back: %w", err)
		}
	}
	s.restore = nil
	return nil
}

// diff returns the batch that takes the state cur to want.
func diff(cur, want map[string][]byte) fxstore.Batch {
	b := fxstore.Batch{Puts: map[string][]byte{}}
	for k, v := range want {
		if w, ok := cur[k]; !ok || string(w) != string(v) {
			b.Puts[k] = v
		}
	}
	for _, k := range slices.Sorted(maps.Keys(cur)) {
		if _, ok := want[k]; !ok {
			b.Deletes = append(b.Deletes, k)
		}
	}
	return b
}

// StorePubSubConfiguration makes cfg, its NodeIds in the namespaces of
// namespaces, the stored configuration in one atomic write of the records
// that change. It settles the store first. A NodeId with an index namespaces
// does not have, which could not be loaded again, fails with
// ua.StatusBadConfigurationError. An error wraps
// fxstore.ErrNotCommitted when nothing of cfg is durable; any other error
// wraps server.ErrPubSubOutcomeUnknown and fences the store until Settle.
func (s *Store) StorePubSubConfiguration(ctx context.Context, cfg *ua.PubSubConfiguration2DataType, namespaces []string) error {
	err := checkConfig(cfg, namespaces)
	var want map[string][]byte
	if err == nil {
		want, err = records(cfg, namespaces)
	}
	if err != nil {
		return fxstore.AsNotCommitted(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fxstore.AsNotCommitted(ErrClosed)
	}
	if err := s.settleLocked(ctx); err != nil {
		return fxstore.AsNotCommitted(err)
	}
	before := s.d.State()
	b := diff(before, want)
	if b.Empty() {
		return nil
	}
	o, err := s.d.Apply(ctx, b)
	switch o {
	case fxstore.Committed:
		return nil
	case fxstore.Unknown:
		s.restore = before
		return fmt.Errorf("pubsubstore: %w; the store is fenced until it is settled: %w", server.ErrPubSubOutcomeUnknown, err)
	default:
		return fmt.Errorf("pubsubstore: %w", err)
	}
}

// checkConfig checks that the NodeIds of cfg have a namespace.
func checkConfig(cfg *ua.PubSubConfiguration2DataType, namespaces []string) error {
	m := checkNames(namespaces)
	for _, d := range cfg.PublishedDataSets {
		if err := m.remap(d); err != nil {
			return unnamed("PublishedDataSet", d.Name, err)
		}
	}
	for _, c := range cfg.Connections {
		if err := m.remap(c); err != nil {
			return unnamed("PubSubConnection", c.Name, err)
		}
	}
	if err := m.remap(topOf(cfg)); err != nil {
		return unnamed("record", topKey, err)
	}
	return nil
}

// LoadPubSubConfiguration returns the stored configuration with its NodeIds and
// QualifiedNames in the namespaces of namespaces, nil when the store holds none.
// With one in a namespace that namespaces does not have the error names each
// component that has one (ua.StatusBadConfigurationError, ErrNamespace) and the
// configuration returned beside it is without them, for the application that
// corrects it; a server does not start with it. The configuration belongs to
// the caller.
func (s *Store) LoadPubSubConfiguration(_ context.Context, namespaces []string) (*ua.PubSubConfiguration2DataType, error) {
	st, err := decodeState(s.d.State())
	if err != nil || st == nil {
		return nil, err
	}
	var errs []error
	pds, conns := st.pds, st.conns
	st.pds, st.conns = nil, nil
	for i, d := range pds {
		if err := newNSMap(st.pdsNS[i], namespaces).remap(d); err != nil {
			errs = append(errs, unnamed("PublishedDataSet", d.Name, err))
			continue
		}
		st.pds = append(st.pds, d)
	}
	for i, c := range conns {
		if err := newNSMap(st.cnNS[i], namespaces).remap(c); err != nil {
			errs = append(errs, unnamed("PubSubConnection", c.Name, err))
			continue
		}
		st.conns = append(st.conns, c)
	}
	if st.top != nil {
		if err := newNSMap(st.topNS, namespaces).remap(st.top); err != nil {
			errs = append(errs, unnamed("record", topKey, err))
			st.top = nil
		}
	}
	return st.config(), errors.Join(errs...)
}
