// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/otfabric/go-opcua/pubsub"
	"github.com/otfabric/go-opcua/ua"
)

// The ConfigurationVersion of the PubSub configuration is "the time of the last
// configuration change" (OPC 10000-14 §9.1.3.2) as a VersionTime, "the time in
// seconds since the year 2000" (OPC 10000-4 §7.43). "The ConfigurationVersion is
// updated to the current time after successful execution of CloseAndUpdate" (Part
// 14 §9.1.3.7.6), and here after each change in the PubSub transaction. It is "the
// time of the last change" (§6.2.12.4) of the PubSubConfiguration2DataType, which
// has SecurityGroups and push targets (§6.2.12.1): the Methods of the Security Key
// Service update it before they return, and a change made on the runtime
// (Server.PubSub), the KeyService or the KeyPusher directly is noticed soon after
// (notePubSub).
//
// With a store (WithPubSubStore) the version is durable before it is shown, with
// the digest of the configuration it is of, that of what the store does not
// have included: "If a Variable is initialized with a VersionTime value, the
// value shall be either loaded from persisted configuration or time
// synchronization shall be available" (Part 4 §7.43). What is changed before
// Start, as by the restore of a PubSubComponentOwner, has no version of its own:
// Start keeps the stored one if the configuration is the one it is of, else there
// is a greater one.

// ErrPubSubVersionExhausted reports a change of the PubSub configuration that has
// no ConfigurationVersion: "the new value shall be greater than the previous
// value" (Part 4 §7.43), and the UInt32 VersionTime is at its end. The last 65536
// are kept for changes that bring an earlier configuration back. It comes with
// ua.StatusBadConfigurationError, and nothing was changed.
var ErrPubSubVersionExhausted = errors.New("server: no ConfigurationVersion of the PubSub configuration is left")

// pubsubVersionReserve are the ConfigurationVersions kept for changes that bring
// an earlier configuration back, lastPubSubVersion is the greatest of the others.
const (
	pubsubVersionReserve = 1 << 16
	lastPubSubVersion    = math.MaxUint32 - pubsubVersionReserve
)

// hasPubSubVersions reports whether changes have ConfigurationVersions: before
// Start those of a configuration that a store keeps have not. The caller holds
// the PubSub transaction.
func (s *Server) hasPubSubVersions() bool { return s.cfg.pubsubStore == nil || s.ps.started }

// checkPubSubVersion reports whether there is a ConfigurationVersion for a change,
// up to limit. A change is checked before it is made, so that it has one when it
// is accepted. The caller holds the PubSub transaction.
func (s *Server) checkPubSubVersion(limit uint32) error {
	if s.hasPubSubVersions() && s.ps.version.Load() >= limit {
		return fmt.Errorf("%w: %w", ErrPubSubVersionExhausted, ua.StatusBadConfigurationError)
	}
	return nil
}

// nextPubSubVersion returns the ConfigurationVersion of a configuration that
// changes now, after last: greater, also for two changes in a second or with a
// clock that was set back.
func nextPubSubVersion(last uint32) uint32 {
	return max(min(versionTime(time.Now()), lastPubSubVersion), last+1)
}

// CheckPubSubConfigurationChange reports whether the PubSub configuration can be
// changed, in several steps and back again, for a caller that must know before it
// begins: the error wraps [ErrPubSubVersionExhausted] and
// ua.StatusBadConfigurationError. It is ua.StatusBadNotSupported without PubSub,
// and [ErrStoreBusy] when a change in progress takes longer than [WithStoreWait].
func (s *Server) CheckPubSubConfigurationChange() error {
	if s.PubSub() == nil {
		return ua.StatusBadNotSupported
	}
	if err := s.beginPubSub(context.Background()); err != nil {
		return err
	}
	defer s.ps.txn.end()
	return s.checkPubSubVersion(lastPubSubVersion - pubsubVersionReserve)
}

// UndoPubSubConfiguration is [Server.ChangePubSubConfigurationThen] for fn that
// undoes a change made before, whose caller failed later: it is made also when
// the ConfigurationVersions and GroupVersions of other changes are exhausted
// ([ErrPubSubVersionExhausted], [pubsub.PubSub.BeginUndo]). Like it, it returns
// [ErrStoreBusy] when a change in progress takes longer than [WithStoreWait].
func (s *Server) UndoPubSubConfiguration(fn func(rt *pubsub.PubSub) error, then func(rt *pubsub.PubSub, err error)) error {
	return s.changePubSub(fn, then, true)
}

// setPubSubVersion makes v the ConfigurationVersion, that of the configuration
// with the digest shown, and notifies the monitored items of its Property. The
// caller holds the PubSub transaction.
func (s *Server) setPubSubVersion(v uint32, shown [sha256.Size]byte) {
	s.ps.version.Store(v)
	s.ps.shown = shown
	s.ps.mu.Lock()
	m := s.ps.model
	s.ps.mu.Unlock()
	if m != nil && m.file != nil {
		go m.file.changed()
	}
}

// writePubSubLocked makes the configuration of the runtime the one that the store
// holds. If it is not the one the ConfigurationVersion is of, it has the next one,
// which is shown when it is stored; with none left it keeps the last one, as it was
// not refused before. One that could not be undone is not taken for a change. The
// caller holds the PubSub transaction and has begun a change.
func (s *Server) writePubSubLocked(ctx context.Context) error {
	ps := &s.ps
	cfg := s.PubSub().Configuration()
	ch := &PubSubChange{Context: ctx, Before: cfg, After: cfg, undo: true, version: ps.version.Load(), digest: ps.shown}
	if digest := s.pubsubDigest(cfg, nil); ps.started && !ps.broken && digest != ps.shown {
		if err := s.checkPubSubVersion(lastPubSubVersion); err != nil {
			s.cfg.logger.Warn("pubsub: the configuration changed and keeps its version", "error", err)
		} else {
			ch.version, ch.digest = nextPubSubVersion(ch.version), digest
		}
	}
	if s.cfg.pubsubStore != nil {
		if err := s.storePubSubLocked(ch); err != nil {
			ps.unsettled = ps.unsettled || errors.Is(err, ErrPubSubOutcomeUnknown)
			ps.unnoted = ch.digest != ps.shown
			return err
		}
	}
	ps.unsettled, ps.unnoted = false, false
	if ch.digest != ps.shown {
		s.setPubSubVersion(ch.version, ch.digest)
		s.touchConfigFile()
	}
	return nil
}

// notePubSub gives the configuration a ConfigurationVersion if it changed outside
// of the PubSub transaction, with the Methods of the Security Key Service or by the
// application. If that cannot be stored it is tried again later, and the version
// is not shown before.
// A change in progress is waited for at most WithStoreWait: then the note is
// made in the background (notePubSubSoon).
func (s *Server) notePubSub(ctx context.Context) {
	if s.PubSub() == nil {
		return
	}
	if s.beginPubSub(ctx) != nil {
		s.notePubSubSoon()
		return
	}
	defer s.ps.txn.end()
	s.noteLocked(ctx, nil)
}

// notePubSubThen is notePubSub that calls locked, if not nil, once it holds the
// PubSub transaction and before it reads the configuration.
func (s *Server) notePubSubThen(ctx context.Context, locked func()) {
	rt := s.PubSub()
	if rt == nil {
		if locked != nil {
			locked()
		}
		return
	}
	s.ps.txn.hold() // in the background: no caller waits
	defer s.ps.txn.end()
	s.noteLocked(ctx, locked)
}

// noteLocked is notePubSubThen in the PubSub transaction.
func (s *Server) noteLocked(ctx context.Context, locked func()) {
	ps := &s.ps
	defer ps.backgroundWrite()()
	if locked != nil {
		locked()
	}
	if ps.closed.Load() || !ps.started || ps.broken || s.pubsubDigest(s.PubSub().Configuration(), nil) == ps.shown {
		return
	}
	defer s.beginPubSubChange()()
	s.settlePubSubLocked(ctx)
}

// notePubSubSoon is notePubSub in the background, once for the changes until it
// runs. It runs when it holds the PubSub transaction, and reads the configuration
// after every change made until then: only a change made after that starts
// another one. So at most one waits for the transaction, however often the
// configuration changes meanwhile.
func (s *Server) notePubSubSoon() {
	if s.cfg.pubsub == nil || s.ps.noting.Swap(true) {
		return
	}
	go s.notePubSubThen(context.Background(), func() { s.ps.noting.Store(false) })
}

// versionTime is t as a VersionTime, which is never 0.
func versionTime(t time.Time) uint32 {
	s := t.Unix() - time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	return uint32(min(max(s, 1), math.MaxUint32))
}
