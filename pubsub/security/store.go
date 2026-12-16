// SPDX-License-Identifier: MIT

package security

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/otfabric/go-opcua/ua"
)

// StoredGroup is what a SecurityGroupStore keeps of a SecurityGroup: its
// configuration and where its SecurityTokenIds are. It has no keys: a
// KeyService that restores the group makes new ones, with SecurityTokenIds
// after those the group had.
type StoredGroup struct {
	Config SecurityGroupConfig
	// LastTokenID is the last SecurityTokenId reserved for the group at
	// Since: the KeyService hands out no key after it before it wrote a
	// later one (WithReservedTokenIDs after its last key). The
	// SecurityTokenId "is incremented by 1 each time the KeyLifetime
	// elapses even if no keys are requested" (Part 14 §8.3.2). A store of
	// v1.80.0 and before holds the last SecurityTokenId the group had.
	LastTokenID uint32
	Since       time.Time
	// Instance tells the SecurityGroup from others with its id, before and
	// after it: AddSecurityGroup makes one. It is empty for a group of a
	// store without instances.
	Instance string
	// RemovedUntil, when not zero, makes this the record of a removed
	// SecurityGroup (a tombstone): until then, a SecurityGroup created with
	// its id starts after LastTokenID, as its keys may still be held. Its
	// Config has only the SecurityGroupId. A store that does not keep it
	// restores no SecurityGroup: one without the rest of Config fails
	// OpenKeyService.
	RemovedUntil time.Time
}

// tombstone is a removed SecurityGroup (StoredGroup.RemovedUntil): a
// SecurityGroup created with its id before until starts after last.
type tombstone struct {
	last  uint32
	until time.Time
}

// maxKeysHeld bounds keysHeld, so that the time a tombstone ends stays
// within what a store keeps (Unix nanoseconds).
const maxKeysHeld = 100 * 365 * 24 * time.Hour

// keysHeld is how long after its removal the keys of a SecurityGroup with
// cfg may still be held: every key a Publisher or Subscriber may have, past,
// current and future, expires within it. It is at most maxKeysHeld.
func keysHeld(cfg *SecurityGroupConfig) time.Duration {
	n := time.Duration(cfg.MaxPastKeyCount) + time.Duration(cfg.MaxFutureKeyCount) + 1
	if n > maxKeysHeld/cfg.KeyLifetime {
		return maxKeysHeld
	}
	return n * cfg.KeyLifetime
}

// lastTime is the latest time a store keeps (Unix nanoseconds).
var lastTime = time.Unix(0, math.MaxInt64)

// removedAfter returns the tombstones once groups replace the SecurityGroups:
// those of the SecurityGroups groups no longer has, and those before that
// have not expired and whose id groups does not have (a SecurityGroup
// created with it started after the tombstone). A change computes them once:
// the store and the KeyService hold the same.
func (ks *KeyService) removedAfter(groups map[string]*sksGroup) map[string]tombstone {
	now := ks.clockAt()
	out := make(map[string]tombstone)
	for id, t := range ks.removed {
		if _, ok := groups[id]; !ok && now.Before(t.until) {
			out[id] = t
		}
	}
	for id, g := range ks.groups {
		if _, ok := groups[id]; !ok {
			until := now.Add(keysHeld(&g.cfg))
			if until.After(lastTime) {
				until = lastTime
			}
			out[id] = tombstone{last: ks.reservation(g), until: until}
		}
	}
	return out
}

// tombstonedLocked reports whether a SecurityGroup with the id was removed
// and its tombstone has not expired.
func (ks *KeyService) tombstonedLocked(id string) bool {
	t, ok := ks.removed[id]
	return ok && ks.clockAt().Before(t.until)
}

// admitRemovalsLocked refuses the removal of n SecurityGroups when it would
// make more tombstones that have not expired than the KeyService keeps
// SecurityGroups (WithMaxSecurityGroups): a tombstone cannot be dropped
// while the keys of its SecurityGroup may be held, so removing and adding
// SecurityGroups of new ids stops there until some expire (fail closed).
func (ks *KeyService) admitRemovalsLocked(n int) error {
	live := 0
	for id := range ks.removed {
		if ks.tombstonedLocked(id) {
			live++
		}
	}
	if uint64(live+n) > ks.limit.groups {
		ks.refused.Add(1)
		return fmt.Errorf("pubsub/security: more than %d removed SecurityGroups whose keys may be held: %w", ks.limit.groups, ErrSecurityGroupLimit)
	}
	return nil
}

// aboveLocked makes g, a new SecurityGroup, start after every
// SecurityTokenId a SecurityGroup with its id may have handed out: one
// removed (its tombstone), or one g replaces. Keys are not bound to their
// SecurityTokenIds before they are handed out.
func (ks *KeyService) aboveLocked(g *sksGroup) {
	id := g.cfg.SecurityGroupID
	var floor uint32
	if ks.tombstonedLocked(id) {
		floor = ks.removed[id].last
	} else if old := ks.groups[id]; old != nil {
		floor = ks.reservation(old)
	} else {
		return
	}
	for i := range g.entries {
		floor = NextTokenID(floor)
		g.entries[i].id = floor
	}
}

// SecurityGroupStore keeps the SecurityGroups of a KeyService over a restart
// (OpenKeyService). Package pubsub/sksstore has one on a directory.
type SecurityGroupStore interface {
	// LoadSecurityGroups returns the stored SecurityGroups.
	LoadSecurityGroups(ctx context.Context) ([]StoredGroup, error)
	// StoreSecurityGroups makes groups the stored SecurityGroups, all or
	// nothing, and returns nil when they are durable. After an error the
	// store must hold the SecurityGroups it held before, or refuse later
	// writes until it does. It does not keep groups.
	StoreSecurityGroups(ctx context.Context, groups []StoredGroup) error
}

// StoredTarget is what a PushTargetStore keeps of a push target: its
// configuration and the SecurityGroupIds connected to it.
type StoredTarget struct {
	PushTarget
	SecurityGroups []string
	// Instances are the StoredGroup.Instance of the SecurityGroups, by
	// SecurityGroupId: a KeyPusher connects the target to these only. A store
	// that does not keep them returns nil, and the target is connected to the
	// SecurityGroups with the ids.
	Instances map[string]string
}

func (t *StoredTarget) disconnect(gone func(securityGroupID string) bool) {
	t.SecurityGroups = slices.DeleteFunc(t.SecurityGroups, gone)
	maps.DeleteFunc(t.Instances, func(id, _ string) bool { return gone(id) })
}

// PushTargetStore keeps the push targets of a KeyPusher and their folders
// over a restart (KeyPusherConfig.Store). Package pubsub/sksstore has one on
// a directory.
type PushTargetStore interface {
	// LoadPushTargets returns the stored push targets, and the paths of the
	// folders, a folder before the folders in it.
	LoadPushTargets(ctx context.Context) (targets []StoredTarget, folders [][]string, err error)
	// StorePushTargets makes targets and folders the stored ones, with the
	// conditions of SecurityGroupStore.StoreSecurityGroups.
	StorePushTargets(ctx context.Context, targets []StoredTarget, folders [][]string) error
}

// storeFailure is the error of a change that a store refused: the change is
// not made.
func storeFailure(err error) error {
	return fmt.Errorf("pubsub/security: store: %w: %w", ua.StatusBadInternalError, err)
}

// OpenKeyService returns a KeyService with the SecurityGroups of st, which
// keeps them from then on: AddSecurityGroup, RemoveSecurityGroup,
// InvalidateKeys and ForceKeyRotation return when the change is durable, and
// change nothing when st refuses it (Bad_InternalError). Options are those
// of NewKeyService.
//
// A change whose write st refuses, or does not return from (a panic or
// runtime.Goexit), is not made in the KeyService, but st may hold it. Until
// the KeyService has written all its SecurityGroups again, the next change
// writes them with it and is not made when st refuses that; a push target is
// connected to a SecurityGroup (KeyPusher.ConnectSecurityGroup,
// UpdateConfiguration) only after they are written; SettleUpdate writes them
// on its own. A restart from either state st may hold is consistent, and a
// restored SecurityGroup has SecurityTokenIds after those of every key the
// KeyService handed out.
//
// The store has no keys. A restored SecurityGroup gets new keys, with
// SecurityTokenIds after those it had, as after InvalidateKeys (Part 14
// §8.4.2: "The new current SecurityTokenId shall be incremented beyond the
// SecurityTokenId of the last invalidated future key"): Publishers and
// Subscribers change to them at their next fetch, and get them at once from
// a KeyPusher. A restored SecurityGroup starts after its reservation and the
// reserved number again (WithReservedTokenIDs), and after the KeyLifetimes
// elapsed since: a clock that was set back over the restart repeats no
// SecurityTokenId, and one set forward skips some, as the time the
// KeyService was not running does. No key is handed out before the new
// reservation is written.
//
// It fails when st cannot be loaded or written, holds a SecurityGroup
// AddSecurityGroup refuses, or one whose SecurityTokenIds would pass a full
// cycle since it was written (the reservation, the KeyLifetimes since and its
// keys: an unsafe state, Bad_InvalidState).
func OpenKeyService(ctx context.Context, st SecurityGroupStore, opts ...Option) (*KeyService, error) {
	if st == nil {
		return nil, errors.New("pubsub/security: OpenKeyService needs a store")
	}
	groups, err := st.LoadSecurityGroups(ctx)
	if err != nil {
		return nil, fmt.Errorf("pubsub/security: load the SecurityGroups: %w", err)
	}
	ks := NewKeyService(opts...)
	now := ks.now()
	for _, s := range groups {
		id := s.Config.SecurityGroupID
		if !s.RemovedUntil.IsZero() {
			if _, ok := ks.removed[id]; ok {
				return nil, fmt.Errorf("pubsub/security: the removed SecurityGroup %q: stored twice: %w", id, ua.StatusBadNodeIDExists)
			}
			if now.Before(s.RemovedUntil) {
				ks.removed[id] = tombstone{last: s.LastTokenID, until: s.RemovedUntil}
			} else {
				ks.removed[id] = tombstone{} // expired: for the check of a group with the id
			}
			continue
		}
		var elapsed uint64
		if life := s.Config.KeyLifetime; life > 0 && now.After(s.Since) {
			elapsed = uint64(now.Sub(s.Since) / life)
		}
		// After the reservation, a reservation more (a store of v1.80.0 and
		// before holds the last SecurityTokenId, after which rotation on
		// time handed out ids without a write), and the KeyLifetimes since.
		skip := ks.reserve + max(elapsed, 1)
		if skip+uint64(s.Config.MaxFutureKeyCount)+1 >= tokenIDs {
			return nil, fmt.Errorf("pubsub/security: the stored SecurityGroup %q: its SecurityTokenIds would pass a full cycle: %w",
				s.Config.SecurityGroupID, ua.StatusBadInvalidState)
		}
		g, err := ks.newGroup(s.Config, advanceTokenID(s.LastTokenID, skip), now, ks.src) // without mu
		if err == nil && ks.groups[g.cfg.SecurityGroupID] != nil {
			err = fmt.Errorf("stored twice: %w", ua.StatusBadNodeIDExists)
		}
		if err != nil {
			return nil, fmt.Errorf("pubsub/security: the stored SecurityGroup %q: %w", s.Config.SecurityGroupID, err)
		}
		g.instance = s.Instance
		ks.groups[g.cfg.SecurityGroupID] = g
	}
	for id, t := range ks.removed {
		if ks.groups[id] != nil {
			return nil, fmt.Errorf("pubsub/security: the stored SecurityGroup %q: stored as removed as well: %w", id, ua.StatusBadNodeIDExists)
		}
		if t.until.IsZero() {
			delete(ks.removed, id)
		}
	}
	ks.store = st
	if len(groups) > 0 { // the reservations of the new keys
		if err := st.StoreSecurityGroups(ctx, ks.storedGroups(ks.groups, ks.removed)); err != nil {
			return nil, storeFailure(err)
		}
		ks.reservedLocked(ks.groups)
	}
	return ks, nil
}

// reservation is the reservation a write of g holds: the reserved number of
// SecurityTokenIds after its last key, or the reservation of an earlier
// write of the group whose outcome is not known when that is later.
func (ks *KeyService) reservation(g *sksGroup) uint32 {
	r := advanceTokenID(g.last(), ks.reserve)
	if a, ok := ks.attempted[g.cfg.SecurityGroupID]; ok && tokenDistance(r, a) < tokenIDs/2 {
		return a
	}
	return r
}

// reservedLocked records that the store holds the reservations of groups.
func (ks *KeyService) reservedLocked(groups map[string]*sksGroup) {
	for _, g := range groups {
		g.reserved = ks.reservation(g)
	}
}

// storedGroups returns groups as the store keeps them, sorted by id, with
// their reservations.
func (ks *KeyService) storedGroups(groups map[string]*sksGroup, removed map[string]tombstone) []StoredGroup {
	out := make([]StoredGroup, 0, len(groups)+len(removed))
	for id, t := range removed {
		out = append(out, StoredGroup{Config: SecurityGroupConfig{SecurityGroupID: id}, LastTokenID: t.last, RemovedUntil: t.until})
	}
	for _, g := range groups {
		out = append(out, StoredGroup{
			Config:      cloneConfig(g.cfg),
			LastTokenID: ks.reservation(g),
			Since:       g.curStart,
			Instance:    g.instance,
		})
	}
	slices.SortFunc(out, func(a, b StoredGroup) int {
		return cmp.Compare(a.Config.SecurityGroupID, b.Config.SecurityGroupID)
	})
	return out
}

// newInstance returns the instance of a new SecurityGroup, "" without a store that
// keeps it.
func (ks *KeyService) newInstance() string {
	if ks.store == nil {
		return ""
	}
	return uuid.NewString()
}

// instanceOf returns the instance of a SecurityGroup.
func (ks *KeyService) instanceOf(securityGroupID string) (instance string, ok bool) {
	ks.mu.Lock() // no clock: called under the lock of a KeyPusher
	defer ks.mu.Unlock()
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return "", false
	}
	return g.instance, true
}

// settledInstanceOf returns the instance of a SecurityGroup that the store
// holds: a push target is connected to it when the store holds it. It fails
// when the store may not hold the SecurityGroups and refuses to write them
// again.
//
// The caller may hold the mu of a KeyPusher: the gate is taken only without
// waiting, ErrStoreBusy when a change has it.
func (ks *KeyService) settledInstanceOf(securityGroupID string) (instance string, ok bool, err error) {
	ks.mu.Lock() // no clock: called under the lock of a KeyPusher
	defer ks.mu.Unlock()
	if ks.behind {
		if !ks.tryAcquire() {
			return "", false, ErrStoreBusy
		}
		defer ks.release()
		if err := ks.settledLocked(); err != nil {
			return "", false, err
		}
	}
	g, ok := ks.groups[securityGroupID]
	if !ok {
		return "", false, nil
	}
	return g.instance, true, nil
}

// putLocked makes g the group with the id (nil: none), in the store first:
// the groups change only when the store returned nil.
func (ks *KeyService) putLocked(id string, g *sksGroup) error {
	groups := maps.Clone(ks.groups)
	if g != nil {
		groups[id] = g
	} else {
		delete(groups, id)
	}
	removed := ks.removedAfter(groups)
	if ks.store != nil {
		if err := ks.storeLocked(groups, removed); err != nil {
			return err
		}
	}
	ks.groups, ks.removed = groups, removed
	return nil
}

// storeLocked writes groups, all SecurityGroups, to the store. ks.behind is
// set while the store runs and cleared when it returns nil: a store that
// refuses the write, panics or ends the goroutine (runtime.Goexit) may hold
// groups or the SecurityGroups before them, and the next write of all
// SecurityGroups settles it.
//
// The caller has the gate (acquire), so that two writes never overlap and one
// cannot overwrite a later one, and every write is of the newest state. The
// store is called without ks.mu (unlocked): reads go on, and the
// SecurityGroups groups replaces are frozen until it returns. A store that
// does not return holds the gate: changes fail with ErrStoreBusy after
// WithStoreWait, and the domain stays fenced until it returns (no timeout
// releases it).
func (ks *KeyService) storeLocked(groups map[string]*sksGroup, removed map[string]tombstone) error {
	ks.behind = true
	stored := ks.storedGroups(groups, removed)
	for _, s := range stored {
		if s.RemovedUntil.IsZero() {
			ks.attempted[s.Config.SecurityGroupID] = s.LastTokenID
		}
	}
	var frozen []string
	for id, g := range groups {
		if old := ks.groups[id]; old != nil && old != g && !ks.frozen[id] {
			ks.frozen[id] = true
			frozen = append(frozen, id)
		}
	}
	defer func() { // with ks.mu again
		for _, id := range frozen {
			delete(ks.frozen, id)
		}
	}()
	if err := ks.unlocked(func() error { return ks.store.StoreSecurityGroups(context.Background(), stored) }); err != nil {
		return storeFailure(err)
	}
	ks.behind = false
	// The reservations written: SecurityGroups that rotated meanwhile hand
	// out no key after them.
	for _, s := range stored {
		if g := groups[s.Config.SecurityGroupID]; g != nil && s.RemovedUntil.IsZero() {
			g.reserved = s.LastTokenID
		}
	}
	return nil
}

// settledLocked writes all SecurityGroups to the store again if it may not
// hold them: a change that depends on what the store holds is made after
// this, and not when it fails.
func (ks *KeyService) settledLocked() error {
	if !ks.behind {
		return nil
	}
	return ks.storeLocked(ks.groups, ks.removedAfter(ks.groups))
}

// restore adds the push targets of the store.
func (p *KeyPusher) restore() error {
	if p.cfg.Store == nil {
		return nil
	}
	// NewKeyPusher has the gate, not p.mu, while the store loads; the
	// SecurityGroups of the targets are checked against the KeyService after
	// it (instanceOf).
	targets, folders, err := p.cfg.Store.LoadPushTargets(p.ctx)
	if err != nil {
		return fmt.Errorf("pubsub/security: load the push targets: %w", err)
	}
	p.lock()
	defer p.mu.Unlock()
	for _, f := range folders {
		if err := checkFolder(f); err != nil || len(f) == 0 {
			return fmt.Errorf("pubsub/security: the stored folder %q: %w", f, ua.StatusBadInvalidArgument)
		}
		p.folders = withFolders(p.folders, f)
	}
	stale := false
	for _, s := range targets {
		if err := s.check(p.cfg.UserTokenTypes); err != nil {
			return fmt.Errorf("pubsub/security: the stored push target %q: %w", s.ApplicationURI, err)
		}
		if p.targets[s.ApplicationURI] != nil {
			return fmt.Errorf("pubsub/security: the push target %q is stored twice: %w", s.ApplicationURI, ua.StatusBadNodeIDExists)
		}
		t := newPushTarget(&s.PushTarget)
		for _, g := range s.SecurityGroups {
			// One that the KeyService does not have was removed, also if
			// another one with its id was added.
			if instance, ok := p.ks.instanceOf(g); ok && (s.Instances == nil || s.Instances[g] == instance) {
				t.groups[g] = &pushGroup{instance: instance, due: p.ks.clockAt()}
			} else {
				stale = true
			}
		}
		p.folders = withFolders(p.folders, t.cfg.Folder)
		p.targets[s.ApplicationURI] = t
	}
	if stale { // not connected again when one with its id is added
		if err := p.storeLocked(p.folders, nil); err != nil {
			return err
		}
	}
	for _, t := range p.targets {
		p.startLocked(t)
	}
	return nil
}

// storeLocked writes the folders, and the targets after change, to the
// store. change gets them by ApplicationUri. p.behind is set while the store
// runs and cleared when it returns nil: a store that refuses the write,
// panics or ends the goroutine (runtime.Goexit) may hold it or what it held
// before, and the next write of all push targets settles it. The caller has
// the gate of p; the store is called without p.mu (and without ks.mu in a
// change of both domains): readers see the push targets as they were, and
// the changes follow a store that returned nil.
func (p *KeyPusher) storeLocked(folders [][]string, change func(targets map[string]*StoredTarget)) error {
	if p.cfg.Store == nil {
		return nil
	}
	p.behind = true
	m := make(map[string]*StoredTarget, len(p.targets))
	for uri, t := range p.targets {
		m[uri] = t.stored()
	}
	if change != nil {
		change(m)
	}
	targets := make([]StoredTarget, 0, len(m))
	for _, t := range m {
		targets = append(targets, *t)
	}
	slices.SortFunc(targets, func(a, b StoredTarget) int { return cmp.Compare(a.ApplicationURI, b.ApplicationURI) })
	stale := p.stale
	if err := p.unlocked(func() error {
		return p.cfg.Store.StorePushTargets(context.Background(), targets, folders)
	}); err != nil {
		return storeFailure(err)
	}
	p.behind = p.stale != stale
	return nil
}

// withFolders returns folders with path and the folders above it.
func withFolders(folders [][]string, path []string) [][]string {
	folders = slices.Clip(folders)
	for i := range path {
		f := path[:i+1]
		if !slices.ContainsFunc(folders, func(h []string) bool { return slices.Equal(h, f) }) {
			folders = append(folders, slices.Clone(f))
		}
	}
	return folders
}
