// SPDX-License-Identifier: MIT

// Package sksstore persists the configuration of a Security Key Service
// (OPC 10000-14 §8): the SecurityGroups of a security.KeyService and the
// push targets of a security.KeyPusher. A [Store] is the
// security.SecurityGroupStore of security.OpenKeyService and the
// security.PushTargetStore of security.KeyPusherConfig: each change is one
// atomic write, whatever makes it (the Methods of §8.4 to §8.7 and the Go
// API), and what was written is restored when the SKS starts again.
//
// It keeps no keys. A restored SecurityGroup gets new keys, with
// SecurityTokenIds after those it had (security.OpenKeyService).
//
// It is built on package uafx/fxstore, the persistence of the library, as
// packages server/pubsubstore and server/rolestore are: a Store is one
// [fxstore.Domain] (namespace "sks") on an [fxstore.Store] backend, by
// default an [fxstore.FileStore] in a directory of its own ([OpenDir]). A
// write with an unknown outcome fences the store: later writes are refused
// until Settle has found what the backend holds and, where the write landed
// although the change was not made, has written the records before it back.
//
// The records, by key in the namespace:
//
//	group/<h>   a SecurityGroup,
//	target/<h>  a push target with the SecurityGroupIds connected to it,
//	folders     the folders of push targets in their order, when there
//	            are any: each a format byte (2) and, in the OPC UA Binary
//	            encoding (Part 6 §5.2), the fields of groupBody, targetBody
//	            and foldersBody.
//
// <h> is the first 16 bytes of the SHA-256 of the SecurityGroupId or the
// ApplicationUri, in hexadecimal. The records hold no keys, and the
// UserTokenPolicy of a push target has no identity; a property is as secret as
// the value it was given. Who may change them may
// add a push target, which gets the keys: a FileStore creates its directory
// 0700 and its files 0600, and refuses a directory the group or others may
// write. An application that needs encryption or integrity protection at
// rest wraps the fxstore.Store it passes to Open.
package sksstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/otfabric/go-opcua/internal/nsindex"
	"github.com/otfabric/go-opcua/pubsub/security"
	"github.com/otfabric/go-opcua/uafx/fxstore"
)

// Namespace is the namespace of the records in the backend.
const Namespace = "sks"

// Schema is the first version of the records.
//
// Deprecated: this package writes records of CurrentSchema. The value of Schema
// stays 1.
const Schema = 1

// CurrentSchema is the version of the records this package writes. It reads
// those of version 1, which have no instances of the SecurityGroups.
const CurrentSchema = 2

// Options configure Open and OpenDir.
type Options struct {
	// Owner identifies the SKS, the ApplicationUri of its server: a store
	// another owner wrote is refused (fxstore.ErrForeignOwner).
	Owner string
	// Limits bound the records (zero: the defaults of fxstore, 4 MiB per
	// record).
	Limits fxstore.Limits
	// Namespaces returns the NamespaceArray of the SKS, whose indexes the
	// RolePermissions, GroupProperties and PushTargetProperties have: it is
	// called at every write and load, the first one in Open. They are mapped
	// by URI at a load; one in a namespace that is not there fails it
	// (ErrNamespace). Nil, only those of namespace 0 are stored.
	Namespaces func() []string
}

// Store is the store of one SKS. It implements security.SecurityGroupStore
// and security.PushTargetStore. It is safe for concurrent use; its writes
// are serialized.
type Store struct {
	d       *fxstore.Domain
	backend fxstore.Store
	own     bool // Close closes backend
	ns      func() []string

	mu sync.Mutex
	// restore, when not nil, is the state the store must hold again: that
	// before a write with an unknown outcome, whose change was not made.
	restore map[string][]byte
	closed  bool
}

var (
	_ security.SecurityGroupStore = (*Store)(nil)
	_ security.PushTargetStore    = (*Store)(nil)
)

// ErrNamespace reports a RoleId, the key of a property or a NodeId in one in a
// namespace that Options.Namespaces does not have.
var ErrNamespace = nsindex.ErrNamespace

// ErrClosed is returned by a closed Store.
var ErrClosed = errors.New("sksstore: closed")

// Open opens the store on the backend s, which holds nothing else: the
// namespace "sks" must be the only one in it. It fails when s cannot be
// loaded, belongs to another owner, was written by a newer version, or
// holds records that do not decode (fxstore.ErrCorrupt). Close does not
// close s.
func Open(ctx context.Context, s fxstore.Store, o Options) (*Store, error) {
	d, err := fxstore.OpenDomain(ctx, s, fxstore.DomainOptions{Namespace: Namespace, Owner: o.Owner, Schema: CurrentSchema, Limits: o.Limits})
	if err != nil {
		return nil, fmt.Errorf("sksstore: %w", err)
	}
	st := &Store{d: d, backend: s, ns: o.Namespaces}
	if st.ns == nil {
		st.ns = func() []string { return nsindex.Table(nil) }
	}
	if _, err := decodeState(d.State(), st.ns()); err != nil {
		return nil, err
	}
	return st, nil
}

// OpenDir opens the store in the directory dir with an fxstore.FileStore,
// creating it if missing. The directory belongs to the store: it holds the
// lock file and the data file of the FileStore and nothing else. Close
// closes the FileStore.
func OpenDir(ctx context.Context, dir string, o Options) (*Store, error) {
	fs, err := fxstore.OpenFile(dir, o.Limits)
	if err != nil {
		return nil, fmt.Errorf("sksstore: %w", err)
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
// the records before it back. It returns true when the store accepts writes
// again. Every write settles first, so an application may leave Settle to
// the next change or run it with a backoff.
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
			return fmt.Errorf("sksstore: settle: %w", err)
		}
	}
	if s.restore == nil {
		return nil
	}
	if b := diff(s.d.State(), s.restore, func(string) bool { return true }); !b.Empty() {
		if _, err := s.d.Apply(ctx, b); err != nil {
			return fmt.Errorf("sksstore: settle: write the records back: %w", err)
		}
	}
	s.restore = nil
	return nil
}

// diff returns the batch that takes the records of cur with the keys of to
// want.
func diff(cur, want map[string][]byte, of func(key string) bool) fxstore.Batch {
	b := fxstore.Batch{Puts: map[string][]byte{}}
	for k, v := range want {
		if w, ok := cur[k]; !ok || string(w) != string(v) {
			b.Puts[k] = v
		}
	}
	for _, k := range slices.Sorted(maps.Keys(cur)) {
		if _, ok := want[k]; !ok && of(k) {
			b.Deletes = append(b.Deletes, k)
		}
	}
	return b
}

// isGroup reports whether k is the key of a SecurityGroup, or of a removed
// one.
func isGroup(k string) bool {
	return strings.HasPrefix(k, groupPrefix) || strings.HasPrefix(k, removedPrefix)
}

// write makes want the records with the keys of, in one atomic write, unless
// err is the error of making them.
// It settles the store first. An error wraps fxstore.ErrNotCommitted when
// nothing of want is durable; any other error is an unknown outcome, which
// fences the store until Settle.
func (s *Store) write(ctx context.Context, want map[string][]byte, err error, of func(key string) bool) error {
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
	b := diff(before, want, of)
	if b.Empty() {
		return nil
	}
	o, err := s.d.Apply(ctx, b)
	switch o {
	case fxstore.Committed:
		return nil
	case fxstore.Unknown:
		s.restore = before
		return fmt.Errorf("sksstore: the outcome of the write is unknown; the store is fenced until it is settled: %w", err)
	default:
		return fmt.Errorf("sksstore: %w", err)
	}
}

// StoreSecurityGroups implements security.SecurityGroupStore.
func (s *Store) StoreSecurityGroups(ctx context.Context, groups []security.StoredGroup) error {
	want, err := groupRecords(groups, s.ns())
	return s.write(ctx, want, err, isGroup)
}

// StorePushTargets implements security.PushTargetStore.
func (s *Store) StorePushTargets(ctx context.Context, targets []security.StoredTarget, folders [][]string) error {
	want, err := targetRecords(targets, folders, s.ns())
	return s.write(ctx, want, err, func(k string) bool { return !isGroup(k) })
}

// LoadSecurityGroups implements security.SecurityGroupStore. The groups
// belong to the caller.
func (s *Store) LoadSecurityGroups(context.Context) ([]security.StoredGroup, error) {
	st, err := decodeState(s.d.State(), s.ns())
	return st.groups, err
}

// LoadPushTargets implements security.PushTargetStore. The targets and
// folders belong to the caller.
func (s *Store) LoadPushTargets(context.Context) ([]security.StoredTarget, [][]string, error) {
	st, err := decodeState(s.d.State(), s.ns())
	return st.targets, st.folders, err
}
